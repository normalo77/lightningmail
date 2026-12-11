// On-chain BIP-21 top-up crediting (§30.1): exactly-once credit per txid,
// replay-safe against the full-history transaction poller.
package ledger

import "testing"

func TestCreditOnchainTopup(t *testing.T) {
	l, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.CreateAccount("alice", make([]byte, 33), DefaultQuotaBytes); err != nil {
		t.Fatal(err)
	}
	if err := l.RegisterTopupAddress("bcrt1qtestaddr", "alice"); err != nil {
		t.Fatal(err)
	}
	// unknown address: not credited, no error
	if ok, err := l.CreditOnchainTopup("tx0", []string{"bcrt1qforeign"}, 50000, nil); err != nil || ok {
		t.Fatalf("foreign address: credited=%v err=%v", ok, err)
	}
	// first confirmed receive: credited once
	ok, err := l.CreditOnchainTopup("tx1", []string{"bcrt1qother", "bcrt1qtestaddr"}, 50000, nil)
	if err != nil || !ok {
		t.Fatalf("first credit: ok=%v err=%v", ok, err)
	}
	acc, err := l.GetAccount("alice")
	if err != nil {
		t.Fatal(err)
	}
	if acc.BalanceMsat != 50_000_000 {
		t.Fatalf("balance: %d msat, want 50000000", acc.BalanceMsat)
	}
	// poll replay of the same txid: NOT credited again (money identity)
	if ok, err := l.CreditOnchainTopup("tx1", []string{"bcrt1qtestaddr"}, 50000, nil); err != nil || ok {
		t.Fatalf("replay: credited=%v err=%v", ok, err)
	}
	if acc, _ = l.GetAccount("alice"); acc.BalanceMsat != 50_000_000 {
		t.Fatalf("balance after replay: %d msat", acc.BalanceMsat)
	}
	// second, distinct payment to the same address: credited
	if ok, err := l.CreditOnchainTopup("tx2", []string{"bcrt1qtestaddr"}, 20000, nil); err != nil || !ok {
		t.Fatalf("second credit: ok=%v err=%v", ok, err)
	}
	if acc, _ = l.GetAccount("alice"); acc.BalanceMsat != 70_000_000 {
		t.Fatalf("balance after tx2: %d msat, want 70000000", acc.BalanceMsat)
	}
	// guards: zero/negative amounts and empty txid are no-ops
	for _, bad := range []struct {
		txid string
		sats int64
	}{{"", 100}, {"tx3", 0}, {"tx4", -5}} {
		if ok, err := l.CreditOnchainTopup(bad.txid, []string{"bcrt1qtestaddr"}, bad.sats, nil); err != nil || ok {
			t.Fatalf("bad %+v: credited=%v err=%v", bad, ok, err)
		}
	}
	// credit is stamped in the txlog with the onchain ref
	hist, err := l.History("alice", 10)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, tx := range hist {
		if tx.Kind == KindTopup && len(tx.Ref) > len("topup-onchain:") && tx.Ref[:14] == "topup-onchain:" {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("txlog onchain refs: %d, want 2", found)
	}
}
