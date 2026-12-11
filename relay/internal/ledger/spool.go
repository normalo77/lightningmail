// Etappe R: Versand-Spool (docs/spec-R-spool.md) — the sending relay acts as
// post wagon: failed peer keysend is persisted in pending_send (SQLite,
// survives process restart) and retried by the 60s ticker. Ensure pattern
// like state/retention (CREATE TABLE IF NOT EXISTS, no schemaVersion bump).
// msg_id UNIQUE + INSERT OR IGNORE: a retry can never double-post; recipient
// side is covered by the mailbox msg_id PRIMARY KEY (R0b).
package ledger

import (
	"database/sql"
	"errors"
	"time"
)

type PendingSend struct {
	ID        int64
	MsgID     string // hex of envelope tag 0x02
	Account   string // sender — the dead-refund books to this account
	Recipient string // routing hint from ?to=
	DestNode  string // peer node pubkey resolved on the first attempt
	Envelope  []byte
	BlobRefs  string // JSON array of sha hexes, informational (envelope is authoritative)
	Sats      int64  // postage+tip already debited from the sender
	// SurchargeSats (Porto-Reziprozität P1, E2): the surcharge share of Sats
	// (max(tip, welcome advance)) — base postage = Sats-SurchargeSats. Only
	// stored in P1; the TickSpool memory-write/re-quote accounting is P2.
	SurchargeSats int64
	Status        string // pending | dead
	Attempts      int
	NextTry       int64
	CreatedAt     int64
	UpdatedAt     int64
}

func (l *Ledger) ensurePendingSend() error {
	_, err := l.db.Exec(`CREATE TABLE IF NOT EXISTS pending_send (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		msg_id      TEXT    NOT NULL UNIQUE,
		account     TEXT    NOT NULL,
		recipient   TEXT,
		dest_node   TEXT,
		envelope    BLOB    NOT NULL,
		blob_refs   TEXT,
		sats        INTEGER NOT NULL,
		status      TEXT    NOT NULL DEFAULT 'pending',
		attempts    INTEGER NOT NULL DEFAULT 0,
		next_try    INTEGER NOT NULL,
		created_at  INTEGER NOT NULL,
		updated_at  INTEGER NOT NULL
	)`)
	if err != nil {
		return err
	}
	// Porto-Reziprozität P1: base/surcharge split for spool retries (E2).
	// ALTER ignores "duplicate column" on repeated runs.
	_, err = l.db.Exec(`ALTER TABLE pending_send ADD COLUMN surcharge_sats INTEGER NOT NULL DEFAULT 0`)
	if err != nil && !containsCI(err.Error(), "duplicate column") {
		return err
	}
	return nil
}

// SpoolEnqueue stores a pending delivery; false = msg_id already spooled.
// created_at is stamped here (retention anchor), next_try comes from the caller.
func (l *Ledger) SpoolEnqueue(p *PendingSend) (bool, error) {
	if err := l.ensurePendingSend(); err != nil {
		return false, err
	}
	t := now()
	res, err := l.db.Exec(
		`INSERT OR IGNORE INTO pending_send
		 (msg_id, account, recipient, dest_node, envelope, blob_refs, sats, surcharge_sats, status, attempts, next_try, created_at, updated_at)
		 VALUES (?,?,?,?,?,?,?,?,'pending',0,?,?,?)`,
		p.MsgID, p.Account, p.Recipient, p.DestNode, p.Envelope, p.BlobRefs, p.Sats, p.SurchargeSats, p.NextTry, t, t)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SpoolDue: pending rows whose backoff has elapsed (retry ticker).
func (l *Ledger) SpoolDue(nowUnix int64, limit int) ([]PendingSend, error) {
	if err := l.ensurePendingSend(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(
		`SELECT id, msg_id, account, COALESCE(recipient,''), COALESCE(dest_node,''), envelope,
		        COALESCE(blob_refs,''), sats, surcharge_sats, status, attempts, next_try, created_at, updated_at
		 FROM pending_send WHERE status='pending' AND next_try<=? ORDER BY next_try LIMIT ?`,
		nowUnix, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingSend
	for rows.Next() {
		var p PendingSend
		if err := rows.Scan(&p.ID, &p.MsgID, &p.Account, &p.Recipient, &p.DestNode, &p.Envelope,
			&p.BlobRefs, &p.Sats, &p.SurchargeSats, &p.Status, &p.Attempts, &p.NextTry, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SpoolDelivered removes the row — "delivered" lives on in the receipts system.
func (l *Ledger) SpoolDelivered(id int64) error {
	_, err := l.db.Exec(`DELETE FROM pending_send WHERE id=?`, id)
	return err
}

func (l *Ledger) SpoolFailed(id, nextTry int64) error {
	_, err := l.db.Exec(`UPDATE pending_send SET attempts=attempts+1, next_try=?, updated_at=? WHERE id=?`,
		nextTry, now(), id)
	return err
}

// SpoolTopUpAndAdjust atomically charges the re-quote top-up (txlog
// postage_out, ref 'postage-delta:<msgID>', via applyDeltaTx so the statement
// hash chain stays intact) AND raises the pending row's reserve in ONE SQLite
// transaction (P2-I02): a crash between two separate operations used to leave
// the account debited with a stale pending_send.sats — double charge on the
// next tick or a short dead-letter refund. ErrInsufficient passes through
// unchanged with the row update rolled back (the caller dead-letters with the
// original reserve). false = the row is no longer pending; nothing was charged.
func (l *Ledger) SpoolTopUpAndAdjust(id int64, account string, extraMsat int64, msgID string, sats, surchargeSats int64, rate *RateStamp) (bool, error) {
	if err := l.ensurePendingSend(); err != nil {
		return false, err
	}
	for attempt := 0; attempt < maxRetries; attempt++ {
		tx, err := l.db.Begin()
		if err != nil {
			return false, err
		}
		t := now()
		res, err := tx.Exec(`UPDATE pending_send SET sats=?, surcharge_sats=?, updated_at=? WHERE id=? AND status='pending'`,
			sats, surchargeSats, t, id)
		if err != nil {
			tx.Rollback()
			return false, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			tx.Rollback()
			return false, nil
		}
		if err := applyDeltaTx(tx, account, -extraMsat, KindPostageOut, "postage-delta:"+msgID, "btc", rate, t); err != nil {
			tx.Rollback()
			if errors.Is(err, ErrConflict) {
				time.Sleep(time.Duration(attempt) * time.Millisecond / 4)
				continue
			}
			return false, err
		}
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, ErrConflict
}

// SpoolMarkRejected flips a send to 'rejected-underpaid' (P2 §3.2: the
// RECEIVER discarded the letter as underpaid; the sats stay unclaimed in its
// LND — no refund here, P5). Pending rows are updated in place; for settled
// synchronous sends (no row) a minimal outbox entry is reconstructed from the
// txlog debit ref (ref = msg_id hex) so the sender's user still sees the
// rejection. false = the msg_id belongs to no send of this relay.
func (l *Ledger) SpoolMarkRejected(msgIDHex string) (bool, error) {
	if err := l.ensurePendingSend(); err != nil {
		return false, err
	}
	res, err := l.db.Exec(`UPDATE pending_send SET status='rejected-underpaid', updated_at=? WHERE msg_id=? AND status='pending'`,
		now(), msgIDHex)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return true, nil
	}
	var account string
	err = l.db.QueryRow(`SELECT a.name FROM txlog t JOIN account a ON a.id=t.account_id
		WHERE t.ref=? AND t.kind='postage_out' AND t.delta_msat<0 ORDER BY t.id DESC LIMIT 1`,
		msgIDHex).Scan(&account)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // not ours — ignore (peer broadcast reached a wrong relay)
	}
	if err != nil {
		return false, err
	}
	t := now()
	_, err = l.db.Exec(`INSERT OR IGNORE INTO pending_send
		(msg_id, account, recipient, dest_node, envelope, blob_refs, sats, surcharge_sats, status, attempts, next_try, created_at, updated_at)
		VALUES (?,?,'','',?,0,0,0,'rejected-underpaid',0,?,?,?)`,
		msgIDHex, account, []byte{}, t, t, t)
	if err != nil {
		return false, err
	}
	return true, nil
}

// SpoolMarkDead flips pending→dead; true only for the caller that performed the
// transition, so the postage refund books exactly once.
func (l *Ledger) SpoolMarkDead(id int64) (bool, error) {
	if err := l.ensurePendingSend(); err != nil {
		return false, err
	}
	res, err := l.db.Exec(`UPDATE pending_send SET status='dead', updated_at=? WHERE id=? AND status='pending'`,
		now(), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SpoolMarkDeadAndRefund atomically transitions pending->dead and credits the
// postage refund to the sender in one SQLite transaction (no crash window).
func (l *Ledger) SpoolMarkDeadAndRefund(id int64, account string, refundMsat int64, msgID string, rate *RateStamp) (bool, error) {
	if err := l.ensurePendingSend(); err != nil {
		return false, err
	}
	for attempt := 0; attempt < maxRetries; attempt++ {
		tx, err := l.db.Begin()
		if err != nil {
			return false, err
		}
		t := now()
		res, err := tx.Exec(`UPDATE pending_send SET status='dead', updated_at=? WHERE id=? AND status='pending'`, t, id)
		if err != nil {
			tx.Rollback()
			return false, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			tx.Rollback()
			return false, nil
		}
		if err := applyDeltaTx(tx, account, refundMsat, KindFee, "dead-refund:"+msgID, "btc", rate, t); err != nil {
			tx.Rollback()
			if errors.Is(err, ErrConflict) {
				time.Sleep(time.Duration(attempt) * time.Millisecond / 4)
				continue
			}
			return false, err
		}
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, ErrConflict
}

// SpoolPurgeDead drops dead rows older than maxAgeSec (outbox TTL).
// P2: 'rejected-underpaid' rows share the TTL (they are terminal too).
func (l *Ledger) SpoolPurgeDead(nowUnix, maxAgeSec int64) error {
	if err := l.ensurePendingSend(); err != nil {
		return err
	}
	_, err := l.db.Exec(`DELETE FROM pending_send WHERE status IN ('dead','rejected-underpaid') AND ?-updated_at > ?`, nowUnix, maxAgeSec)
	return err
}

// OutboxEntry is the GET /v1/outbox wire shape (msg_id/status/since).
type OutboxEntry struct {
	MsgID  string `json:"msg_id"`
	Status string `json:"status"`
	Since  int64  `json:"since"`
}

// SpoolOutbox: pending+dead+rejected sends of one sender account (newest
// first). P2 statuses: pending | delivered(row removed) | dead |
// rejected-underpaid (receiver discarded the letter, §3.2).
func (l *Ledger) SpoolOutbox(account string) ([]OutboxEntry, error) {
	if err := l.ensurePendingSend(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(
		`SELECT msg_id, status, created_at FROM pending_send
	 WHERE account=? AND status IN ('pending','dead','rejected-underpaid') ORDER BY created_at DESC`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OutboxEntry{}
	for rows.Next() {
		var e OutboxEntry
		if err := rows.Scan(&e.MsgID, &e.Status, &e.Since); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SpoolPendingCount feeds /health spool:{pending:N}.
func (l *Ledger) SpoolPendingCount() (int, error) {
	if err := l.ensurePendingSend(); err != nil {
		return 0, err
	}
	var n int
	err := l.db.QueryRow(`SELECT COUNT(*) FROM pending_send WHERE status='pending'`).Scan(&n)
	return n, err
}
