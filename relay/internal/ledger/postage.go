// Porto-Reziprozität P1 (porto-reziprozitaet-plan v3.1 §3.1): per-account
// postage override (account.postage_meur), reciprocity memory (peer_postage)
// and the underpayment audit trail (unclaimed_postage). Lazy-ensure pattern
// like ensureHold/ensureDrive — NO schemaVersion bump and NO new txlog kinds,
// so the statement hash-chain stays untouched (F-07).
package ledger

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/lightningmail/relay/internal/config"
)

// ensurePostage is idempotent: the ALTER ignores duplicate columns, the
// CREATEs are IF NOT EXISTS. Safe on fresh DBs and upgrades alike.
func (l *Ledger) ensurePostage() error {
	if _, err := l.db.Exec(`ALTER TABLE account ADD COLUMN postage_meur INTEGER NOT NULL DEFAULT 0`); err != nil &&
		!containsCI(err.Error(), "duplicate column") {
		return err
	}
	if _, err := l.db.Exec(`CREATE TABLE IF NOT EXISTS peer_postage (
		account_id     INTEGER NOT NULL,
		peer_hash      BLOB    NOT NULL,
		last_paid_msat INTEGER NOT NULL,
		updated_at     INTEGER NOT NULL,
		PRIMARY KEY (account_id, peer_hash)
	)`); err != nil {
		return err
	}
	_, err := l.db.Exec(`CREATE TABLE IF NOT EXISTS unclaimed_postage (
		payment_hash  TEXT PRIMARY KEY,
		amt_msat      INTEGER NOT NULL,
		required_msat INTEGER NOT NULL,
		sender_hash   BLOB,
		msg_id        TEXT,
		created_at    INTEGER NOT NULL
	)`)
	return err
}

// SetPostageOverride sets the account's per-letter base price in milli-EUR
// (0 = relay default). E4: capped at 100 € = 100.000 meur.
func (l *Ledger) SetPostageOverride(name string, meur int64) error {
	if err := l.ensurePostage(); err != nil {
		return err
	}
	if meur < 0 || meur > config.MaxPostageOverrideMEur {
		return fmt.Errorf("ledger: postage_meur %d outside 0..%d (E4 cap 100 EUR)", meur, config.MaxPostageOverrideMEur)
	}
	res, err := l.db.Exec(`UPDATE account SET postage_meur=?, updated_at=? WHERE name=?`, meur, now(), name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetPeerPostage: base postage (msat) accountID last paid to peerHash —
// the reciprocity memory (E2: basis WITHOUT tip/welcome surcharge).
// peerHash = sha256(client pubkey) = recipient_hash, stable over relay moves.
func (l *Ledger) GetPeerPostage(accountID int64, peerHash [32]byte) (int64, bool, error) {
	if err := l.ensurePostage(); err != nil {
		return 0, false, err
	}
	var msat int64
	err := l.db.QueryRow(`SELECT last_paid_msat FROM peer_postage WHERE account_id=? AND peer_hash=?`,
		accountID, peerHash[:]).Scan(&msat)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return msat, true, nil
}

// SetPeerPostage upserts the memory. Call ONLY on settled outgoing sends —
// incoming mail must never write (no poisoning, plan v3.1 §5).
func (l *Ledger) SetPeerPostage(accountID int64, peerHash [32]byte, msat int64) error {
	if err := l.ensurePostage(); err != nil {
		return err
	}
	_, err := l.db.Exec(`
		INSERT INTO peer_postage (account_id, peer_hash, last_paid_msat, updated_at) VALUES (?,?,?,?)
		ON CONFLICT(account_id, peer_hash)
		DO UPDATE SET last_paid_msat=excluded.last_paid_msat, updated_at=excluded.updated_at`,
		accountID, peerHash[:], msat, now())
	return err
}

// LogUnclaimed records an underpaid incoming keysend (payment_hash = LND
// r_hash; INSERT OR IGNORE = idempotent on invoice replay). Audit trail only —
// deliberately NOT a txlog kind, so statements/CSV stay untouched (F-07).
func (l *Ledger) LogUnclaimed(paymentHash string, amtMsat, requiredMsat int64, senderHash []byte, msgID string) error {
	if err := l.ensurePostage(); err != nil {
		return err
	}
	_, err := l.db.Exec(`INSERT OR IGNORE INTO unclaimed_postage
		(payment_hash, amt_msat, required_msat, sender_hash, msg_id, created_at) VALUES (?,?,?,?,?,?)`,
		paymentHash, amtMsat, requiredMsat, senderHash, msgID, now())
	return err
}

// UnclaimedRow is one recorded underpayment for the admin panel (P3).
type UnclaimedRow struct {
	PaymentHash  string `json:"payment_hash"`
	AmtMsat      int64  `json:"amt_msat"`
	RequiredMsat int64  `json:"required_msat"`
	SenderHash   string `json:"sender_hash,omitempty"`
	MsgID        string `json:"msg_id,omitempty"`
	CreatedAt    int64  `json:"created_at"`
}

// SumUnclaimed: count + total msat of recorded underpayments (admin view, P3).
func (l *Ledger) SumUnclaimed() (count, amtMsat int64, err error) {
	if err := l.ensurePostage(); err != nil {
		return 0, 0, err
	}
	err = l.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(amt_msat),0) FROM unclaimed_postage`).Scan(&count, &amtMsat)
	return
}

// ListUnclaimed returns the newest limit underpayments (admin view, P3).
func (l *Ledger) ListUnclaimed(limit int) ([]UnclaimedRow, error) {
	if err := l.ensurePostage(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := l.db.Query(`SELECT payment_hash, amt_msat, required_msat, sender_hash, COALESCE(msg_id,''), created_at
		FROM unclaimed_postage ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UnclaimedRow
	for rows.Next() {
		var r UnclaimedRow
		var sh []byte
		if err := rows.Scan(&r.PaymentHash, &r.AmtMsat, &r.RequiredMsat, &sh, &r.MsgID, &r.CreatedAt); err != nil {
			return nil, err
		}
		if len(sh) > 0 {
			r.SenderHash = hex.EncodeToString(sh)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
