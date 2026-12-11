// Package ledger: SQLite-backed account balances + transaction log
// (docs/spec.md §8). Driver modernc.org/sqlite — pure Go, no CGO.
// Money is stored as integer msat; writes use optimistic locking on the
// account.version column (spec §8.2), never balance-UPDATE-without-check.
// v3 (Etappe 4a): persistent auth tokens, blob ACL, storage quota.
// v4 (Etappe B): txlog currency + tax stamp (§25/§26), kinds card_out/card_in.
package ledger

import (
	"crypto/sha256"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lightningmail/lm1/envelope"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaFS embed.FS

const schemaVersion = 4

type Kind string

const (
	KindPostageOut Kind = "postage_out"
	KindPostageIn  Kind = "postage_in"
	KindTopup      Kind = "topup"
	KindWithdraw   Kind = "withdraw"
	KindFee        Kind = "fee"
)

var (
	ErrNotFound         = errors.New("ledger: account not found")
	ErrInsufficient     = errors.New("ledger: insufficient balance")
	ErrConflict         = errors.New("ledger: version conflict retries exhausted")
	ErrInvalidKind      = errors.New("ledger: invalid tx kind")
	ErrDuplicateAccount = errors.New("ledger: account name or recipient_hash already exists")
	ErrQuotaExceeded    = errors.New("ledger: storage quota exceeded")
	ErrBlobNotFound     = errors.New("ledger: blob not found")
)

const maxRetries = 32

// DefaultQuotaBytes: default quota for new accounts (100 MiB, Etappe 4a).
// since Etappe J1 relayd passes cfg.Drive.QuotaMB instead.
const DefaultQuotaBytes int64 = 104857600

type Ledger struct{ db *sql.DB }

type Account struct {
	ID            int64
	Name          string
	MailboxPubkey []byte
	RecipientHash [32]byte
	BalanceMsat   int64
	QuotaBytes    int64
	Version       int64
	// PostageMEur (Porto-Reziprozität P1): per-account base price override in
	// milli-EUR; 0 = relay default. E4 cap: config.MaxPostageOverrideMEur.
	PostageMEur int64
}

type Tx struct {
	ID        int64
	AccountID int64
	DeltaMsat int64
	Kind      Kind
	Ref       string
	CreatedAt int64
	// Etappe B (§25/§26): currency + tax stamp. RateSrc=="" = unrated
	// (e.g. regtest without a rate — CONCEPT §25: no after-the-fact rating).
	Currency    string
	EurMicro    int64
	RateTs      int64
	RateSrc     string
	RateMEurBtc int64
}

func Open(path string) (*Ledger, error) {
	dsn := path
	if path != ":memory:" {
		dsn = path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	l := &Ledger{db: db}
	if err := l.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	// Porto-Reziprozität P1: lazy schema additions (account.postage_meur,
	// peer_postage, unclaimed_postage) — idempotent, no schemaVersion bump.
	if err := l.ensurePostage(); err != nil {
		db.Close()
		return nil, err
	}
	return l, nil
}

func (l *Ledger) Close() error { return l.db.Close() }

func (l *Ledger) migrate() error {
	var v int
	if err := l.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v == schemaVersion {
		return nil
	}
	if v > schemaVersion {
		return fmt.Errorf("ledger: unsupported schema version %d (max %d)", v, schemaVersion)
	}
	if v == 3 {
		return l.migrate3to4()
	}
	if v != 0 {
		return fmt.Errorf("ledger: unsupported schema version %d", v)
	}
	stmts, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		return err
	}
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(string(stmts)); err != nil {
		tx.Rollback()
		return fmt.Errorf("ledger: migrate: %w", err)
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", schemaVersion)); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// migrate3to4 (Etappe B, §25/§26): txlog gets currency + tax stamp and
// the kind CHECK adds card_out/card_in. SQLite cannot ALTER a CHECK →
// rebuild the table, keeping the rows (ids/created_at stable).
// DDL must match schema.sql exactly (used there for fresh DBs).
func (l *Ledger) migrate3to4() error {
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	stmts := []string{
		`ALTER TABLE txlog RENAME TO txlog_v3`,
		`CREATE TABLE txlog (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL REFERENCES account(id),
  delta_msat INTEGER NOT NULL,
  kind       TEXT    NOT NULL CHECK (kind IN
             ('postage_out','postage_in','topup','withdraw','fee','card_out','card_in')),
  ref        TEXT,
  currency   TEXT    NOT NULL DEFAULT 'btc',
  eur_micro  INTEGER,
  rate_ts    INTEGER,
  rate_src   TEXT,
  rate_meur_per_btc INTEGER,
  created_at INTEGER NOT NULL
)`,
		`INSERT INTO txlog (id, account_id, delta_msat, kind, ref, created_at)
   SELECT id, account_id, delta_msat, kind, ref, created_at FROM txlog_v3`,
		`DROP TABLE txlog_v3`,
		`CREATE INDEX txlog_account_idx ON txlog(account_id, id)`,
		`PRAGMA user_version=4`,
	}
	for _, s := range stmts {
		if _, err := tx.Exec(s); err != nil {
			tx.Rollback()
			return fmt.Errorf("ledger: migrate v3->v4: %w", err)
		}
	}
	return tx.Commit()
}

func now() int64 { return time.Now().Unix() }

func RecipientHash(mailboxPubkey []byte) [32]byte {
	return sha256.Sum256(mailboxPubkey)
}

func (l *Ledger) CreateAccount(name string, mailboxPubkey []byte, quotaBytes int64) (*Account, error) {
	h := RecipientHash(mailboxPubkey)
	t := now()
	res, err := l.db.Exec(
		`INSERT INTO account (name, mailbox_pubkey, recipient_hash, balance_msat, quota_bytes, version, created_at, updated_at)
     VALUES (?,?,?,0,?,0,?,?)`, name, mailboxPubkey, h[:], quotaBytes, t, t)
	if err != nil {
		if isUnique(err) {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateAccount, name)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Account{ID: id, Name: name, MailboxPubkey: mailboxPubkey,
		RecipientHash: h, BalanceMsat: 0, QuotaBytes: quotaBytes, Version: 0}, nil
}

// AddQuotaBytes raises (delta>0) or lowers an account's storage quota.
func (l *Ledger) AddQuotaBytes(name string, delta int64) error {
	res, err := l.db.Exec(`UPDATE account SET quota_bytes=quota_bytes+?, updated_at=? WHERE name=?`,
		delta, now(), name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (l *Ledger) GetAccount(name string) (*Account, error) {
	a := &Account{}
	var h []byte
	err := l.db.QueryRow(
		`SELECT id, name, mailbox_pubkey, recipient_hash, balance_msat, quota_bytes, version, postage_meur
     FROM account WHERE name=?`, name).
		Scan(&a.ID, &a.Name, &a.MailboxPubkey, &h, &a.BalanceMsat, &a.QuotaBytes, &a.Version, &a.PostageMEur)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	copy(a.RecipientHash[:], h)
	return a, nil
}

func (l *Ledger) LookupByRecipientHash(h [32]byte) (*Account, error) {
	a := &Account{}
	var hb []byte
	err := l.db.QueryRow(
		`SELECT id, name, mailbox_pubkey, recipient_hash, balance_msat, quota_bytes, version, postage_meur
     FROM account WHERE recipient_hash=?`, h[:]).
		Scan(&a.ID, &a.Name, &a.MailboxPubkey, &hb, &a.BalanceMsat, &a.QuotaBytes, &a.Version, &a.PostageMEur)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	copy(a.RecipientHash[:], hb)
	return a, nil
}

func (l *Ledger) Balance(name string) (int64, error) {
	a, err := l.GetAccount(name)
	if err != nil {
		return 0, err
	}
	return a.BalanceMsat, nil
}

// RateStamp = tax stamp (§25 G1): rate snapshot at booking time.
// money as integer µEUR instead of a eur_cent float: postage would be 0 in
// whole cents (precision loss); the CSV export converts. eur_micro = msat*MEurPerBtc/1e8.
type RateStamp struct {
	MEurPerBtc int64  // EUR per BTC × 1000
	Ts         int64  // rate fetch time (unix)
	Src        string // "manual" | feed host
}

func (r *RateStamp) EurMicro(msat int64) int64 {
	if r == nil || r.MEurPerBtc <= 0 {
		return 0
	}
	return msat * r.MEurPerBtc / 100000000
}

func (l *Ledger) ApplyDelta(name string, deltaMsat int64, kind Kind, ref string) error {
	return l.ApplyDeltaMeta(name, deltaMsat, kind, ref, "btc", nil)
}

// applyDeltaTx executes one balance update + txlog insert inside an existing tx.
// Returns ErrConflict if the optimistic version check missed (caller retries tx).
func applyDeltaTx(tx *sql.Tx, name string, deltaMsat int64, kind Kind, ref, currency string, rate *RateStamp, t int64) error {
	if !validKind(kind) {
		return fmt.Errorf("%w: %s", ErrInvalidKind, kind)
	}
	if currency == "" {
		currency = "btc"
	}
	var id, bal, ver int64
	err := tx.QueryRow(`SELECT id, balance_msat, version FROM account WHERE name=?`, name).
		Scan(&id, &bal, &ver)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	newBal := bal + deltaMsat
	if newBal < 0 {
		return ErrInsufficient
	}
	res, err := tx.Exec(
		`UPDATE account SET balance_msat=?, version=?, updated_at=? WHERE id=? AND version=?`,
		newBal, ver+1, t, id, ver)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrConflict
	}
	var eurMicro, rateTs, rateMEur, rateSrc any
	if rate != nil && rate.MEurPerBtc > 0 {
		eurMicro, rateTs, rateSrc, rateMEur = rate.EurMicro(deltaMsat), rate.Ts, rate.Src, rate.MEurPerBtc
	}
	_, err = tx.Exec(
		`INSERT INTO txlog (account_id, delta_msat, kind, ref, currency, eur_micro, rate_ts, rate_src, rate_meur_per_btc, created_at)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
		id, deltaMsat, string(kind), ref, currency, eurMicro, rateTs, rateSrc, rateMEur, t)
	return err
}

// DeliverLocal atomically debits sender, inserts the letter into the local
// recipient's mailbox (preserving timelock hold_until), and credits recipient
// in a single SQLite transaction. Idempotent on msgID.
func (l *Ledger) DeliverLocal(senderName string, recipientID int64, recipientName string, msgID [32]byte, envBin []byte, sendMsat int64, msgIDHex string, rate *RateStamp) (bool, error) {
	if err := l.ensureHold(); err != nil {
		return false, err
	}
	for attempt := 0; attempt < maxRetries; attempt++ {
		tx, err := l.db.Begin()
		if err != nil {
			return false, err
		}
		var dupSeq sql.NullInt64
		_ = tx.QueryRow(`SELECT seq FROM mailbox WHERE msg_id=?`, msgID[:]).Scan(&dupSeq)
		if dupSeq.Valid {
			tx.Rollback()
			return false, nil
		}
		var maxSeq sql.NullInt64
		if err := tx.QueryRow(`SELECT MAX(seq) FROM mailbox WHERE account_id=?`, recipientID).Scan(&maxSeq); err != nil {
			tx.Rollback()
			return false, err
		}
		nextSeq := int64(1)
		if maxSeq.Valid {
			nextSeq = maxSeq.Int64 + 1
		}
		t := now()
		hold := int64(0)
		if env, derr := envelope.Decode(envBin); derr == nil && env.NotBefore > 0 {
			hold = env.NotBefore
			if capT := t + 10*365*86400; hold > capT {
				hold = capT
			}
		}
		if err := applyDeltaTx(tx, senderName, -sendMsat, KindPostageOut, msgIDHex, "btc", rate, t); err != nil {
			tx.Rollback()
			if errors.Is(err, ErrConflict) {
				time.Sleep(time.Duration(attempt) * time.Millisecond / 4)
				continue
			}
			return false, err
		}
		res, err := tx.Exec(
			`INSERT OR IGNORE INTO mailbox (msg_id, account_id, envelope, received_msat, seq, seen, created_at, hold_until)
     VALUES (?,?,?,?,?,0,?,?)`, msgID[:], recipientID, envBin, sendMsat, nextSeq, t, hold)
		if err != nil {
			tx.Rollback()
			return false, err
		}
		n, _ := res.RowsAffected()
		if n > 0 {
			if err := applyDeltaTx(tx, recipientName, sendMsat, KindPostageIn, msgIDHex, "btc", rate, t); err != nil {
				tx.Rollback()
				if errors.Is(err, ErrConflict) {
					time.Sleep(time.Duration(attempt) * time.Millisecond / 4)
					continue
				}
				return false, err
			}
		}
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return n > 0, nil
	}
	return false, ErrConflict
}

// ApplyDeltaMeta books with currency (§26) + optional rate stamp (§25).
// rate==nil → columns NULL ("unrated", e.g. regtest without a rate).
func (l *Ledger) ApplyDeltaMeta(name string, deltaMsat int64, kind Kind, ref, currency string, rate *RateStamp) error {
	if !validKind(kind) {
		return fmt.Errorf("%w: %s", ErrInvalidKind, kind)
	}
	if currency == "" {
		currency = "btc"
	}
	for attempt := 0; attempt < maxRetries; attempt++ {
		var id, bal, ver int64
		err := l.db.QueryRow(`SELECT id, balance_msat, version FROM account WHERE name=?`, name).
			Scan(&id, &bal, &ver)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		newBal := bal + deltaMsat
		if newBal < 0 {
			return ErrInsufficient
		}
		tx, err := l.db.Begin()
		if err != nil {
			return err
		}
		t := now()
		res, err := tx.Exec(
			`UPDATE account SET balance_msat=?, version=?, updated_at=? WHERE id=? AND version=?`,
			newBal, ver+1, t, id, ver)
		if err != nil {
			tx.Rollback()
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			tx.Rollback()
			time.Sleep(time.Duration(attempt) * time.Millisecond / 4)
			continue
		}
		var eurMicro, rateTs, rateMEur any
		var rateSrc any
		if rate != nil && rate.MEurPerBtc > 0 {
			eurMicro, rateTs, rateSrc, rateMEur = rate.EurMicro(deltaMsat), rate.Ts, rate.Src, rate.MEurPerBtc
		}
		if _, err := tx.Exec(
			`INSERT INTO txlog (account_id, delta_msat, kind, ref, currency, eur_micro, rate_ts, rate_src, rate_meur_per_btc, created_at)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
			id, deltaMsat, string(kind), ref, currency, eurMicro, rateTs, rateSrc, rateMEur, t); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return nil
	}
	return ErrConflict
}

func (l *Ledger) History(name string, limit int) ([]Tx, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := l.db.Query(
		`SELECT t.id, t.account_id, t.delta_msat, t.kind, COALESCE(t.ref,''), t.created_at,
        COALESCE(t.currency,'btc'), COALESCE(t.eur_micro,0), COALESCE(t.rate_ts,0),
        COALESCE(t.rate_src,''), COALESCE(t.rate_meur_per_btc,0)
     FROM txlog t JOIN account a ON a.id=t.account_id
     WHERE a.name=? ORDER BY t.id DESC LIMIT ?`, name, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tx
	for rows.Next() {
		var tx Tx
		if err := rows.Scan(&tx.ID, &tx.AccountID, &tx.DeltaMsat, &tx.Kind, &tx.Ref, &tx.CreatedAt,
			&tx.Currency, &tx.EurMicro, &tx.RateTs, &tx.RateSrc, &tx.RateMEurBtc); err != nil {
			return nil, err
		}
		out = append(out, tx)
	}
	return out, rows.Err()
}

// HasMessage checks if msgID already exists in the mailbox (dedup, replay rejection).
func (l *Ledger) HasMessage(msgID [32]byte) (bool, error) {
	var exists int
	err := l.db.QueryRow(`SELECT COUNT(*) FROM mailbox WHERE msg_id=?`, msgID[:]).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists > 0, nil
}

// MsgWasSent checks txlog for a postage_out entry with this ref (send dedup).
func (l *Ledger) MsgWasSent(ref string) (bool, error) {
	var exists int
	err := l.db.QueryRow(`SELECT COUNT(*) FROM txlog WHERE kind="postage_out" AND ref=?`, ref).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists > 0, nil
}

// MsgWasCredited checks txlog for a postage_in entry with this ref (credit
// dedup, P2-I01). txlog rows are NEVER removed when a mail is deleted, so
// the ingest replay guard can recognise an already-paid invoice even after
// the recipient deleted the delivered mail — HasMessage alone would then
// reprocess it (double credit, or false re-reject at raised postage).
// Covers the regular and the welcome/signup credit (both postage_in, ref=msgID).
func (l *Ledger) MsgWasCredited(ref string) (bool, error) {
	var exists int
	err := l.db.QueryRow(`SELECT COUNT(*) FROM txlog WHERE kind="postage_in" AND ref=?`, ref).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists > 0, nil
}

func (l *Ledger) CreditRecipient(name string, amountMsat int64, ref string) error {
	return l.ApplyDelta(name, amountMsat, KindPostageIn, ref)
}

// --- Mailbox (store & forward, spec §8.1 mailbox table) ---

type Message struct {
	MsgID        [32]byte
	AccountID    int64
	Envelope     []byte
	ReceivedMsat int64
	Seq          int64
	Seen         bool
	CreatedAt    int64
}

// PutMessage stores a delivered message. msg_id is UNIQUE:
// repeated events for the same payment return inserted=false so the
// caller does NOT credit the balance twice (money identity!).
func (l *Ledger) PutMessage(msgID [32]byte, accountID int64, envBin []byte, receivedMsat int64) (int64, bool, error) {
	var dupSeq sql.NullInt64
	_ = l.db.QueryRow(`SELECT seq FROM mailbox WHERE msg_id=?`, msgID[:]).Scan(&dupSeq)
	if dupSeq.Valid {
		return dupSeq.Int64, false, nil
	}
	var maxSeq sql.NullInt64
	err := l.db.QueryRow(`SELECT MAX(seq) FROM mailbox WHERE account_id=?`, accountID).Scan(&maxSeq)
	if err != nil {
		return 0, false, err
	}
	nextSeq := int64(1)
	if maxSeq.Valid {
		nextSeq = maxSeq.Int64 + 1
	}
	t := now()
	if err := l.ensureHold(); err != nil {
		return 0, false, err
	}
	// Etappe TL (timelock post): optional envelope tag 0x0B keeps the letter
	// hidden from the inbox until that unix time. Decode is best-effort here —
	// signatures were verified upstream; an unreadable envelope must never
	// reject an already-paid letter, it simply falls back to no hold.
	hold := int64(0)
	if env, derr := envelope.Decode(envBin); derr == nil && env.NotBefore > 0 {
		hold = env.NotBefore
		if capT := t + 10*365*86400; hold > capT { // sanity: hold at most 10 years
			hold = capT
		}
	}
	res, err := l.db.Exec(
		`INSERT OR IGNORE INTO mailbox (msg_id, account_id, envelope, received_msat, seq, seen, created_at, hold_until)
     VALUES (?,?,?,?,?,0,?,?)`, msgID[:], accountID, envBin, receivedMsat, nextSeq, t, hold)
	if err != nil {
		return 0, false, err
	}
	n, _ := res.RowsAffected()
	return nextSeq, n > 0, nil
}

func (l *Ledger) ListMessages(accountID int64, afterSeq int64, limit int) ([]Message, error) {
	if limit <= 0 {
		limit = 50
	}
	if err := l.ensureHold(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(
		`SELECT msg_id, account_id, envelope, received_msat, seq, seen, created_at
     FROM mailbox WHERE account_id=? AND seq > ? AND (hold_until = 0 OR hold_until <= ?) ORDER BY seq DESC LIMIT ?`,
		accountID, afterSeq, now(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var msgs []Message
	for rows.Next() {
		var m Message
		var mid, env []byte
		var seen int
		if err := rows.Scan(&mid, &m.AccountID, &env, &m.ReceivedMsat, &m.Seq, &seen, &m.CreatedAt); err != nil {
			return nil, err
		}
		copy(m.MsgID[:], mid)
		m.Envelope = env
		m.Seen = seen != 0
		msgs = append(msgs, m)
	}
	return msgs, rows.Err()
}

// --- Persistent auth tokens (Etappe 4a) ---

const tokenLifetime = 24 * 3600 // 24 hours

// --- M2.5 state sync: one encrypted slot per account, versioned via CAS ---
// shortcut: CREATE IF NOT EXISTS on every access — upgrade path instead of
// a schemaVersion bump; upgrade once a real migration scheme exists.

func (l *Ledger) ensureState() error {
	_, err := l.db.Exec(`CREATE TABLE IF NOT EXISTS state (
		account_id INTEGER PRIMARY KEY,
		version    INTEGER NOT NULL DEFAULT 0,
		blob       BLOB,
		updated_at INTEGER NOT NULL
	)`)
	return err
}

// GetState returns version and blob (version 0, nil blob when empty).
func (l *Ledger) GetState(accountID int64) (int64, []byte, error) {
	if err := l.ensureState(); err != nil {
		return 0, nil, err
	}
	var v int64
	var blob []byte
	err := l.db.QueryRow(`SELECT version, blob FROM state WHERE account_id=?`, accountID).Scan(&v, &blob)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	return v, blob, nil
}

// PutState writes the blob only when the expected version matches and
// returns (newVersion, nil) or (currentVersion, ErrConflict).
func (l *Ledger) PutState(accountID int64, expectVersion int64, blob []byte) (int64, error) {
	if err := l.ensureState(); err != nil {
		return 0, err
	}
	tx, err := l.db.Begin()
	if err != nil {
		return 0, err
	}
	var cur int64
	err = tx.QueryRow(`SELECT version FROM state WHERE account_id=?`, accountID).Scan(&cur)
	empty := errors.Is(err, sql.ErrNoRows)
	if err != nil && !empty {
		tx.Rollback()
		return 0, err
	}
	if !empty && cur != expectVersion {
		tx.Rollback()
		return cur, ErrConflict
	}
	if empty && expectVersion != 0 {
		tx.Rollback()
		return 0, ErrConflict
	}
	next := expectVersion + 1
	if empty {
		_, err = tx.Exec(`INSERT INTO state (account_id, version, blob, updated_at) VALUES (?,?,?,?)`,
			accountID, next, blob, now())
	} else {
		_, err = tx.Exec(`UPDATE state SET version=?, blob=?, updated_at=? WHERE account_id=?`,
			next, blob, now(), accountID)
	}
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return next, nil
}

func (l *Ledger) StoreToken(tokenHex, accountName string) error {
	h := sha256.Sum256([]byte(tokenHex))
	t := now()
	_, err := l.db.Exec(
		`INSERT OR REPLACE INTO auth_tokens (token_hash, account_name, created_at, expires_at)
     VALUES (?,?,?,?)`, h[:], accountName, t, t+tokenLifetime)
	return err
}

// LookupToken returns the account name for a valid, non-expired token.
func (l *Ledger) LookupToken(tokenHex string) (string, error) {
	h := sha256.Sum256([]byte(tokenHex))
	var name string
	var expires int64
	err := l.db.QueryRow(
		`SELECT account_name, expires_at FROM auth_tokens WHERE token_hash=?`, h[:]).
		Scan(&name, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if now() > expires {
		l.db.Exec(`DELETE FROM auth_tokens WHERE token_hash=?`, h[:])
		return "", nil
	}
	return name, nil
}

// CleanExpiredTokens removes expired tokens from the DB.
func (l *Ledger) CleanExpiredTokens() error {
	_, err := l.db.Exec(`DELETE FROM auth_tokens WHERE expires_at < ?`, now())
	return err
}

// --- Blob ACL + Quota (Etappe 4a) ---

// RegisterBlobRef records that an account owns/has access to a blob.
// fresh=false → row already existed (Etappe 7: byte postage is charged only
// once per (account, blob) — dedup doesn't charge twice).
// kind (Etappe J1): "mail" | "drive". Promotion is sticky: an existing
// row is at most upgraded mail→drive, never back.
func (l *Ledger) RegisterBlobRef(accountID int64, sha256 [32]byte, size int64, kind string) (fresh bool, err error) {
	if err := l.ensureDrive(); err != nil {
		return false, err
	}
	t := now()
	res, err := l.db.Exec(
		`INSERT OR IGNORE INTO blob_refs (sha256, account_id, bytes, created_at, kind)
     VALUES (?,?,?,?,?)`, sha256[:], accountID, size, t, kind)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		return true, nil
	}
	if kind == "drive" {
		if _, err := l.db.Exec(
			`UPDATE blob_refs SET kind='drive' WHERE sha256=? AND account_id=? AND kind!='drive'`,
			sha256[:], accountID); err != nil {
			return false, err
		}
	}
	return false, nil
}

// HasBlobAccess returns true if the account has a blob_ref for this sha256.
func (l *Ledger) HasBlobAccess(accountID int64, sha256 [32]byte) (bool, error) {
	var exists int
	err := l.db.QueryRow(
		`SELECT COUNT(*) FROM blob_refs WHERE sha256=? AND account_id=?`,
		sha256[:], accountID).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists > 0, nil
}

// BlobUsage returns total bytes stored by an account.
func (l *Ledger) BlobUsage(accountID int64) (int64, error) {
	var total sql.NullInt64
	err := l.db.QueryRow(
		`SELECT SUM(bytes) FROM blob_refs WHERE account_id=?`, accountID).Scan(&total)
	if err != nil {
		return 0, err
	}
	if !total.Valid {
		return 0, nil
	}
	return total.Int64, nil
}

// CheckQuota returns nil if account can store additionalBytes without exceeding quota.
func (l *Ledger) CheckQuota(name string, additionalBytes int64) error {
	a, err := l.GetAccount(name)
	if err != nil {
		return err
	}
	used, err := l.BlobUsage(a.ID)
	if err != nil {
		return err
	}
	if used+additionalBytes > a.QuotaBytes {
		return ErrQuotaExceeded
	}
	return nil
}

func validKind(k Kind) bool {
	switch k {
	case KindPostageOut, KindPostageIn, KindTopup, KindWithdraw, KindFee:
		return true
	}
	return false
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// --- M3 Retention: blob_refs.downloaded_at + Sweep ---

func (l *Ledger) ensureRetention() error {
	// ALTER TABLE ignores "duplicate column" on repeated runs.
	_, err := l.db.Exec(`ALTER TABLE blob_refs ADD COLUMN downloaded_at INTEGER NOT NULL DEFAULT 0`)
	if err != nil && !containsCI(err.Error(), "duplicate column") {
		return err
	}
	return nil
}

func containsCI(hay, needle string) bool {
	return strings.Contains(strings.ToLower(hay), needle)
}

// MarkBlobDownloaded sets the stamp exactly once per account+blob.
func (l *Ledger) MarkBlobDownloaded(accountID int64, sha [32]byte) error {
	if err := l.ensureRetention(); err != nil {
		return err
	}
	_, err := l.db.Exec(`UPDATE blob_refs SET downloaded_at=? WHERE sha256=? AND account_id=? AND downloaded_at=0`,
		now(), sha, accountID)
	return err
}

// RetentionSweep returns the shas to delete:
//   - all references downloaded AND the latest download older than grace, or
//   - older than maxAge (relative to the oldest reference = delivery date).
func (l *Ledger) RetentionSweep(nowUnix, graceSec, maxSec int64) ([][]byte, error) {
	if err := l.ensureRetention(); err != nil {
		return nil, err
	}
	if err := l.ensureDrive(); err != nil {
		return nil, err
	}
	// HAVING (Etappe J1): a sha with even one drive ref is never purged.
	rows, err := l.db.Query(`SELECT sha256, MIN(created_at), MAX(downloaded_at), COUNT(*) FROM blob_refs
     GROUP BY sha256 HAVING SUM(CASE WHEN kind='drive' THEN 1 ELSE 0 END)=0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var sha []byte
		var minCreate, maxDl, cnt int64
		if err := rows.Scan(&sha, &minCreate, &maxDl, &cnt); err != nil {
			return nil, err
		}
		allDl := maxDl > 0
		expDl := graceSec >= 0 && allDl && nowUnix-maxDl > graceSec
		expAge := maxSec >= 0 && nowUnix-minCreate > maxSec
		if expDl || expAge {
			cp := make([]byte, len(sha))
			copy(cp, sha)
			out = append(out, cp)
		}
	}
	return out, rows.Err()
}

// DeleteBlobRefs removes the reference rows after file deletion (quota drops).
func (l *Ledger) DeleteBlobRefs(sha []byte) error {
	_, err := l.db.Exec(`DELETE FROM blob_refs WHERE sha256=?`, sha)
	return err
}

// --- Etappe TL (timelock post): mailbox.hold_until hides letters until a unix time ---

func (l *Ledger) ensureHold() error {
	// ALTER TABLE ignores "duplicate column" on repeated runs.
	_, err := l.db.Exec(`ALTER TABLE mailbox ADD COLUMN hold_until INTEGER NOT NULL DEFAULT 0`)
	if err != nil && !containsCI(err.Error(), "duplicate column") {
		return err
	}
	return nil
}

// --- Etappe J1 (Drive): blob_refs.kind = 'mail' | 'drive' ---

func (l *Ledger) ensureDrive() error {
	// ALTER TABLE ignores "duplicate column" on repeated runs.
	_, err := l.db.Exec(`ALTER TABLE blob_refs ADD COLUMN kind TEXT NOT NULL DEFAULT 'mail'`)
	if err != nil && !containsCI(err.Error(), "duplicate column") {
		return err
	}
	return nil
}

// HasDriveRef: true if the account holds this sha as a drive file.
func (l *Ledger) HasDriveRef(accountID int64, sha [32]byte) (bool, error) {
	if err := l.ensureDrive(); err != nil {
		return false, err
	}
	var exists int
	err := l.db.QueryRow(
		`SELECT COUNT(*) FROM blob_refs WHERE sha256=? AND account_id=? AND kind='drive'`,
		sha[:], accountID).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists > 0, nil
}

// RemoveDriveRef deletes the account's drive ref (no way back for
// mail refs, v0) and returns the number of all remaining refs for the sha.
func (l *Ledger) RemoveDriveRef(accountID int64, sha [32]byte) (remaining int64, err error) {
	if err := l.ensureDrive(); err != nil {
		return 0, err
	}
	if _, err := l.db.Exec(
		`DELETE FROM blob_refs WHERE sha256=? AND account_id=? AND kind='drive'`,
		sha[:], accountID); err != nil {
		return 0, err
	}
	err = l.db.QueryRow(`SELECT COUNT(*) FROM blob_refs WHERE sha256=?`, sha[:]).Scan(&remaining)
	return remaining, err
}

// DeleteMessage permanently removes one message from the account's mailbox and
// releases its mail-only blob_refs (drive-promoted refs are never touched).
// Returns orphan blob hashes whose global refcount dropped to zero so the
// caller can unlink their files on disk.
func (l *Ledger) DeleteMessage(accountID int64, msgID [32]byte) (deleted bool, orphanBlobs [][32]byte, err error) {
	if err := l.ensureDrive(); err != nil {
		return false, nil, err
	}
	tx, err := l.db.Begin()
	if err != nil {
		return false, nil, err
	}
	defer tx.Rollback()

	var envBin []byte
	err = tx.QueryRow(`SELECT envelope FROM mailbox WHERE account_id=? AND msg_id=?`,
		accountID, msgID[:]).Scan(&envBin)
	if err == sql.ErrNoRows {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	res, err := tx.Exec(`DELETE FROM mailbox WHERE account_id=? AND msg_id=?`, accountID, msgID[:])
	if err != nil {
		return false, nil, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, nil, nil
	}

	// Best-effort envelope decode to release mail-scoped blob refs; never fail
	// deletion if a legacy/corrupt envelope cannot be decoded.
	// shortcut: blob_refs keys on (sha256, account_id) without msg_id, so two
	// distinct mails sharing an identical attachment in the same account would
	// both lose their ref if one is deleted; upgrade when per-message refcounts matter.
	if env, derr := envelope.Decode(envBin); derr == nil && len(env.BlobRefs) > 0 {
		seen := make(map[[32]byte]struct{}, len(env.BlobRefs))
		for _, sha := range env.BlobRefs {
			if _, dup := seen[sha]; dup {
				continue
			}
			seen[sha] = struct{}{}
			if _, err := tx.Exec(
				`DELETE FROM blob_refs WHERE sha256=? AND account_id=? AND kind!='drive'`,
				sha[:], accountID); err != nil {
				return false, nil, err
			}
			var remaining int64
			if err := tx.QueryRow(`SELECT COUNT(*) FROM blob_refs WHERE sha256=?`, sha[:]).Scan(&remaining); err != nil {
				return false, nil, err
			}
			if remaining == 0 {
				orphanBlobs = append(orphanBlobs, sha)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return false, nil, err
	}
	return true, orphanBlobs, nil
}
