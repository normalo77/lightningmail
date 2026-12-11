// Porto-Reziprozität: ingest enforcement — checkIngestPostage computes the
// receiver-side required minimum (P1: warn + unclaimed journal); enforceReject
// decides delivery (P2 Scharfschaltung: reject by default, enforce=log keeps
// the P1 log-only transition mode, T19).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/lightningmail/lm1/envelope"
	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/ledger"
	"github.com/lightningmail/relay/internal/postage"
)

func TestCheckIngestPostageLogOnly(t *testing.T) {
	cfg := &config.Config{Postage: config.Postage{ForeignSats: 10, WelcomeSats: 30}}
	l, err := ledger.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := postage.New(cfg, nil)

	pub := make([]byte, 33)
	pub[0] = 0x02
	acct, err := l.CreateAccount("alice", pub, 0)
	if err != nil {
		t.Fatal(err)
	}
	var sender [33]byte
	sender[0] = 0x03
	env := &envelope.Envelope{SenderPubkey: sender, RecipientHash: acct.RecipientHash}

	// underpaid: required=10, paid=5 → journaled, and the caller still delivers
	env.MsgID = [32]byte{1}
	if req := checkIngestPostage(l, p, acct, env, 5, "rhash1"); req != 10 {
		t.Fatalf("required: got %d, want 10", req)
	}
	n, amt, err := l.SumUnclaimed()
	if err != nil || n != 1 || amt != 5_000 {
		t.Fatalf("unclaimed: n=%d amt=%d err=%v, want 1/5000/nil", n, amt, err)
	}

	// replay of the same invoice → payment_hash PK keeps it idempotent
	checkIngestPostage(l, p, acct, env, 5, "rhash1")
	if n, _, _ := l.SumUnclaimed(); n != 1 {
		t.Fatalf("replay: n=%d, want 1", n)
	}

	// sufficiently paid → no journal entry
	env.MsgID = [32]byte{2}
	checkIngestPostage(l, p, acct, env, 10, "rhash2")
	if n, _, _ := l.SumUnclaimed(); n != 1 {
		t.Fatalf("paid: n=%d, want 1", n)
	}

	// signup → welcome basis 30 sats (3×); underpaid journaled with the
	// signup requirement, delivery still proceeds (log-only)
	env.Signup = true
	env.MsgID = [32]byte{3}
	if req := checkIngestPostage(l, p, acct, env, 29, "rhash3"); req != 30 {
		t.Fatalf("signup required: got %d, want 30", req)
	}
	env.Signup = false

	// reciprocity: alice's relay last paid this sender 50 sats → she now
	// requires ≥ 50 back from him (Bernd's symmetry case)
	if err := l.SetPeerPostage(acct.ID, sha256.Sum256(sender[:]), 50_000); err != nil {
		t.Fatal(err)
	}
	env.MsgID = [32]byte{4}
	if req := checkIngestPostage(l, p, acct, env, 49, "rhash4"); req != 50 {
		t.Fatalf("reciprocity required: got %d, want 50", req)
	}
	if n, _, _ := l.SumUnclaimed(); n != 3 {
		t.Fatalf("journal count: %d, want 3", n)
	}
	// ratchet down: memory drops to 2 sats → required falls back to default 10
	if err := l.SetPeerPostage(acct.ID, sha256.Sum256(sender[:]), 2_000); err != nil {
		t.Fatal(err)
	}
	if req := checkIngestPostage(l, p, acct, env, 10, "rhash5"); req != 10 {
		t.Fatalf("ratchet down: got %d, want 10", req)
	}
}

// P2 Scharfschaltung (T19): default/reject discards underpaid keysends,
// enforce=log keeps the P1 transition mode (deliver + warn + journal).
func TestEnforceRejectModes(t *testing.T) {
	cfg := &config.Config{}
	if !enforceReject(cfg, 5, 10) {
		t.Fatal("default (empty) must reject underpayment (P2 scharf)")
	}
	cfg.Postage.Enforce = "reject"
	if !enforceReject(cfg, 5, 10) {
		t.Fatal("reject mode must reject")
	}
	cfg.Postage.Enforce = "log"
	if enforceReject(cfg, 5, 10) {
		t.Fatal("log mode must deliver (P1 transition, T19)")
	}
	cfg.Postage.Enforce = ""
	if enforceReject(cfg, 10, 10) || enforceReject(cfg, 11, 10) {
		t.Fatal("sufficient payment must never reject")
	}
}

// P2-I01: after the recipient deletes a delivered mail the mailbox row is
// gone while the settled invoice can still replay after a relay restart —
// HasMessage alone would reprocess the paid letter (second postage_in
// credit, or false re-reject at raised postage). The guard must fall back to
// the txlog credit entry, which mail deletion never removes.
func TestReplayGuardAfterDeleteNoDoubleCredit(t *testing.T) {
	l, err := ledger.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	pub := make([]byte, 33)
	pub[0] = 0x02
	acct, err := l.CreateAccount("alice", pub, 0)
	if err != nil {
		t.Fatal(err)
	}
	msgID := [32]byte{7}
	ref := hex.EncodeToString(msgID[:])

	// deliver + credit — the regular ingest outcome
	if _, inserted, err := l.PutMessage(msgID, acct.ID, []byte("env"), 10_000); err != nil || !inserted {
		t.Fatalf("put: inserted=%v err=%v", inserted, err)
	}
	if err := l.CreditRecipient("alice", 10_000, ref); err != nil {
		t.Fatal(err)
	}
	bal, err := l.Balance("alice")
	if err != nil || bal != 10_000 {
		t.Fatalf("balance: %d %v", bal, err)
	}
	// delivered, not deleted → the mailbox check alone already skips
	if !replayAlreadySettled(l, msgID) {
		t.Fatal("replay with mailbox row must be skipped")
	}

	// recipient deletes the mail → mailbox row gone, txlog row stays
	if deleted, _, err := l.DeleteMessage(acct.ID, msgID); err != nil || !deleted {
		t.Fatalf("delete: %v %v", deleted, err)
	}
	if exists, _ := l.HasMessage(msgID); exists {
		t.Fatal("mailbox row must be gone after delete (the P2-I01 blind spot)")
	}
	if !replayAlreadySettled(l, msgID) {
		t.Fatal("replay of an already-credited (deleted) mail must be skipped via txlog")
	}
	// skipped → no second credit, no mailbox re-insert, no unclaimed journal
	if got, _ := l.Balance("alice"); got != bal {
		t.Fatalf("balance changed on replay: %d -> %d", bal, got)
	}
	if exists, _ := l.HasMessage(msgID); exists {
		t.Fatal("replay must not re-insert the mailbox row")
	}
	if n, _, err := l.SumUnclaimed(); err != nil || n != 0 {
		t.Fatalf("replay must not journal unclaimed: n=%d err=%v", n, err)
	}

	// a genuinely new invoice is still processed
	if replayAlreadySettled(l, [32]byte{8}) {
		t.Fatal("unknown msgID must not be skipped")
	}
}
