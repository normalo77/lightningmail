// Porto-Reziprozität P1: ensurePostage (idempotent, fresh + upgrade),
// override/memory/unclaimed ledger methods, spool surcharge column, cascade.
package ledger

import (
	"path/filepath"
	"testing"
)

func postageTestAccount(t *testing.T, l *Ledger, name string) *Account {
	t.Helper()
	pub := make([]byte, 33)
	pub[0] = 0x02
	pub[1] = byte(len(name))
	copy(pub[2:], name)
	a, err := l.CreateAccount(name, pub, 0)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestEnsurePostageIdempotentFreshAndUpgrade(t *testing.T) {
	// fresh DB: Open already ran ensurePostage; running it again must be a
	// no-op (duplicate-column guard + CREATE IF NOT EXISTS).
	l, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := l.ensurePostage(); err != nil {
			t.Fatalf("ensurePostage run %d: %v", i, err)
		}
		if err := l.ensurePendingSend(); err != nil {
			t.Fatalf("ensurePendingSend run %d: %v", i, err)
		}
	}
	l.Close()

	// upgrade path: file DB closed + reopened → ensurePostage re-runs on the
	// existing schema (simulates relayd restart on an already-migrated DB).
	path := filepath.Join(t.TempDir(), "ledger.db")
	l1, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a := postageTestAccount(t, l1, "alice")
	if err := l1.SetPostageOverride("alice", 5000); err != nil {
		t.Fatal(err)
	}
	if err := l1.Close(); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	got, err := l2.GetAccount("alice")
	if err != nil {
		t.Fatal(err)
	}
	if got.PostageMEur != 5000 || got.ID != a.ID {
		t.Fatalf("upgrade lost postage_meur: %+v", got)
	}
}

func TestSetPostageOverride(t *testing.T) {
	l, _ := Open(":memory:")
	defer l.Close()
	postageTestAccount(t, l, "alice")

	if err := l.SetPostageOverride("alice", 100_000); err != nil { // E4 cap: exactly 100 € ok
		t.Fatal(err)
	}
	a, _ := l.GetAccount("alice")
	if a.PostageMEur != 100_000 {
		t.Fatalf("got %d, want 100000", a.PostageMEur)
	}
	if err := l.SetPostageOverride("alice", 100_001); err == nil {
		t.Fatal("override above E4 cap must be rejected")
	}
	if err := l.SetPostageOverride("alice", -1); err == nil {
		t.Fatal("negative override must be rejected")
	}
	if err := l.SetPostageOverride("ghost", 10); err != ErrNotFound {
		t.Fatalf("unknown account: got %v, want ErrNotFound", err)
	}
	// reset to relay default
	if err := l.SetPostageOverride("alice", 0); err != nil {
		t.Fatal(err)
	}
	a, _ = l.LookupByRecipientHash(a.RecipientHash)
	if a.PostageMEur != 0 {
		t.Fatalf("reset failed: %d", a.PostageMEur)
	}
}

func TestPeerPostageMemoryUpsert(t *testing.T) {
	l, _ := Open(":memory:")
	defer l.Close()
	a := postageTestAccount(t, l, "alice")
	var peer [32]byte
	copy(peer[:], "bob-pubkey-hash")

	if ms, ok, err := l.GetPeerPostage(a.ID, peer); err != nil || ok || ms != 0 {
		t.Fatalf("miss: got %d/%v/%v, want 0/false/nil", ms, ok, err)
	}
	if err := l.SetPeerPostage(a.ID, peer, 100_000); err != nil {
		t.Fatal(err)
	}
	if ms, ok, err := l.GetPeerPostage(a.ID, peer); err != nil || !ok || ms != 100_000 {
		t.Fatalf("hit: got %d/%v/%v, want 100000/true/nil", ms, ok, err)
	}
	// UPSERT overwrites; ratchet down must work (no floor, F-05)
	if err := l.SetPeerPostage(a.ID, peer, 20_000); err != nil {
		t.Fatal(err)
	}
	if ms, _, _ := l.GetPeerPostage(a.ID, peer); ms != 20_000 {
		t.Fatalf("upsert: got %d, want 20000", ms)
	}
	// per-account isolation: another account has no memory of the same peer
	b := postageTestAccount(t, l, "carol")
	if _, ok, _ := l.GetPeerPostage(b.ID, peer); ok {
		t.Fatal("memory leaked across accounts")
	}
}

func TestLogUnclaimedIdempotent(t *testing.T) {
	l, _ := Open(":memory:")
	defer l.Close()
	a := postageTestAccount(t, l, "alice")
	if err := l.LogUnclaimed("rhash1", 5_000, 10_000, a.RecipientHash[:], "msg1"); err != nil {
		t.Fatal(err)
	}
	// invoice replay → INSERT OR IGNORE on payment_hash
	if err := l.LogUnclaimed("rhash1", 5_000, 10_000, a.RecipientHash[:], "msg1"); err != nil {
		t.Fatal(err)
	}
	if err := l.LogUnclaimed("rhash2", 7_000, 10_000, a.RecipientHash[:], "msg2"); err != nil {
		t.Fatal(err)
	}
	n, amt, err := l.SumUnclaimed()
	if err != nil || n != 2 || amt != 12_000 {
		t.Fatalf("got n=%d amt=%d err=%v, want 2/12000/nil", n, amt, err)
	}
}

func TestCascadeDeletesPostageTables(t *testing.T) {
	l, _ := Open(":memory:")
	defer l.Close()
	alice := postageTestAccount(t, l, "alice")
	bob := postageTestAccount(t, l, "bob")

	// bob's memory + bob as underpaying sender in the audit trail
	if err := l.SetPeerPostage(bob.ID, alice.RecipientHash, 40_000); err != nil {
		t.Fatal(err)
	}
	if err := l.LogUnclaimed("rh-bob", 1_000, 10_000, bob.RecipientHash[:], "m1"); err != nil {
		t.Fatal(err)
	}
	// alice-side rows must SURVIVE bob's deletion
	if err := l.SetPeerPostage(alice.ID, bob.RecipientHash, 10_000); err != nil {
		t.Fatal(err)
	}
	if err := l.LogUnclaimed("rh-alice", 2_000, 10_000, alice.RecipientHash[:], "m2"); err != nil {
		t.Fatal(err)
	}

	if _, err := l.DeleteAccountCascade("bob"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := l.GetPeerPostage(bob.ID, alice.RecipientHash); ok {
		t.Fatal("peer_postage survived cascade")
	}
	n, _, _ := l.SumUnclaimed()
	if n != 1 {
		t.Fatalf("unclaimed rows after cascade: %d, want 1 (alice's)", n)
	}
	if _, ok, _ := l.GetPeerPostage(alice.ID, bob.RecipientHash); !ok {
		t.Fatal("alice's memory must survive bob's cascade")
	}
}

func TestPendingSendSurchargeColumn(t *testing.T) {
	l, _ := Open(":memory:")
	defer l.Close()
	ok, err := l.SpoolEnqueue(&PendingSend{
		MsgID: "aa", Account: "alice", Envelope: []byte{1},
		Sats: 5010, SurchargeSats: 5000, NextTry: 100,
	})
	if err != nil || !ok {
		t.Fatalf("enqueue: %v %v", ok, err)
	}
	due, err := l.SpoolDue(100, 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("due: %v %v", due, err)
	}
	// E2 split: base = Sats - SurchargeSats (P2 books the memory from this)
	if due[0].SurchargeSats != 5000 || due[0].Sats != 5010 {
		t.Fatalf("surcharge roundtrip: %+v", due[0])
	}
}
