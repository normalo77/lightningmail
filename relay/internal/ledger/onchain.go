// On-chain BIP-21 unified top-up (CONCEPT §30.1): the relay hands out lnd
// wallet addresses per account and credits confirmed on-chain receives
// exactly once, mirroring the Bolt11 settle crediting in relayd ingest.
package ledger

import (
	"database/sql"
	"errors"
	"time"
)

func (l *Ledger) ensureOnchain() error {
	_, err := l.db.Exec(`
CREATE TABLE IF NOT EXISTS topup_addr (
  address    TEXT PRIMARY KEY,
  account    TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS topup_onchain (
  txid       TEXT PRIMARY KEY,
  address    TEXT NOT NULL,
  account    TEXT NOT NULL,
  sats       INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);`)
	return err
}

// RegisterTopupAddress records a fresh lnd on-chain address issued to an
// account by POST /v1/topup (BIP-21 URI).
func (l *Ledger) RegisterTopupAddress(address, account string) error {
	if err := l.ensureOnchain(); err != nil {
		return err
	}
	_, err := l.db.Exec(
		`INSERT OR IGNORE INTO topup_addr(address, account, created_at) VALUES (?,?,?)`,
		address, account, time.Now().Unix())
	return err
}

// CreditOnchainTopup credits a confirmed on-chain receive to the account that
// owns one of the destination addresses. The txid primary key makes crediting
// exactly-once even though the transaction poller replays the full wallet
// history; credited is true only on the first insert (money identity, same
// rule as the Bolt11 PutMessage-inserted flag). rate may be nil (unrated).
func (l *Ledger) CreditOnchainTopup(txid string, destAddrs []string, sats int64, rate *RateStamp) (bool, error) {
	if txid == "" || sats <= 0 {
		return false, nil
	}
	if err := l.ensureOnchain(); err != nil {
		return false, err
	}
	var addr, acct string
	for _, a := range destAddrs {
		err := l.db.QueryRow(`SELECT address, account FROM topup_addr WHERE address=?`, a).Scan(&addr, &acct)
		if err == nil {
			break
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	if acct == "" {
		return false, nil // not one of our issued top-up addresses
	}
	if _, err := l.GetAccount(acct); err != nil {
		return false, err
	}
	res, err := l.db.Exec(
		`INSERT OR IGNORE INTO topup_onchain(txid, address, account, sats, created_at) VALUES (?,?,?,?,?)`,
		txid, addr, acct, sats, time.Now().Unix())
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil // already credited (poll replay after restart)
	}
	ref := "topup-onchain:" + txid
	if rate != nil {
		err = l.ApplyDeltaMeta(acct, sats*1000, KindTopup, ref, "btc", rate)
	} else {
		err = l.ApplyDelta(acct, sats*1000, KindTopup, ref)
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
