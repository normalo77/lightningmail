// P2-I02: the TickSpool re-quote top-up (txlog 'postage-delta:<msgID>') and
// the pending_send reserve adjust must commit atomically — separate
// operations left a crash window with the account debited but
// pending_send.sats stale (double charge on the next tick / short dead-letter
// refund).
package ledger

import (
	"errors"
	"testing"
)

func spoolTestRow(t *testing.T, l *Ledger, msgID string, sats int64) PendingSend {
	t.Helper()
	ok, err := l.SpoolEnqueue(&PendingSend{
		MsgID: msgID, Account: "alice", Envelope: []byte("env"),
		Sats: sats, NextTry: 1,
	})
	if err != nil || !ok {
		t.Fatalf("enqueue %s: ok=%v err=%v", msgID, ok, err)
	}
	due, err := l.SpoolDue(2, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range due {
		if p.MsgID == msgID {
			return p
		}
	}
	t.Fatalf("row %s not due: %+v", msgID, due)
	return PendingSend{}
}

func TestSpoolTopUpAndAdjust(t *testing.T) {
	l := openTestLedger(t)
	pub := make([]byte, 33)
	pub[0] = 0x02
	if _, err := l.CreateAccount("alice", pub, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyDelta("alice", 1_000_000, KindTopup, "fund"); err != nil {
		t.Fatal(err)
	}

	// (a) success: debit + reserve adjust in one shot, statement chain intact
	row := spoolTestRow(t, l, "aa11", 10)
	ok, err := l.SpoolTopUpAndAdjust(row.ID, "alice", 90_270, "aa11", 100, 5, nil)
	if err != nil || !ok {
		t.Fatalf("top-up: ok=%v err=%v", ok, err)
	}
	if bal, _ := l.Balance("alice"); bal != 1_000_000-90_270 {
		t.Fatalf("balance = %d, want %d", bal, 1_000_000-90_270)
	}
	due, _ := l.SpoolDue(2, 10)
	if len(due) != 1 || due[0].Sats != 100 || due[0].SurchargeSats != 5 || due[0].Status != "pending" {
		t.Fatalf("row after top-up: %+v", due)
	}
	hist, _ := l.History("alice", 50)
	deltas := 0
	for _, tx := range hist {
		if tx.Ref == "postage-delta:aa11" && tx.Kind == KindPostageOut && tx.DeltaMsat == -90_270 {
			deltas++
		}
	}
	if deltas != 1 {
		t.Fatalf("want exactly one postage-delta txlog row, got %d", deltas)
	}
	rows, head, err := l.StatementChain("alice", 0, 0)
	if err != nil || len(rows) != 2 || head == "" {
		t.Fatalf("chain: rows=%d head=%q err=%v", len(rows), head, err)
	}
	for i, r := range rows {
		want := GenesisHash("alice")
		if i > 0 {
			want = rows[i-1].Hash
		}
		if r.PrevHash != want {
			t.Fatalf("hash chain broken at row %d", i)
		}
	}

	// (b) row no longer pending → NO charge, NO txlog row (rollback path)
	bal, _ := l.Balance("alice")
	if dead, err := l.SpoolMarkDead(row.ID); err != nil || !dead {
		t.Fatalf("mark dead: %v %v", dead, err)
	}
	ok, err = l.SpoolTopUpAndAdjust(row.ID, "alice", 50_000, "aa11", 200, 5, nil)
	if err != nil || ok {
		t.Fatalf("dead row: ok=%v err=%v, want false/nil", ok, err)
	}
	if got, _ := l.Balance("alice"); got != bal {
		t.Fatalf("dead row must not charge: %d -> %d", bal, got)
	}
	hist, _ = l.History("alice", 50)
	for _, tx := range hist {
		if tx.Ref == "postage-delta:aa11" && tx.DeltaMsat == -50_000 {
			t.Fatal("dead row must not write a txlog row")
		}
	}

	// (c) insufficient balance → ErrInsufficient unchanged, row NOT adjusted
	row2 := spoolTestRow(t, l, "bb22", 10)
	bal, _ = l.Balance("alice")
	if _, err := l.SpoolTopUpAndAdjust(row2.ID, "alice", bal+1, "bb22", 1000, 0, nil); !errors.Is(err, ErrInsufficient) {
		t.Fatalf("err = %v, want ErrInsufficient", err)
	}
	if got, _ := l.Balance("alice"); got != bal {
		t.Fatalf("insufficient must not charge: %d -> %d", bal, got)
	}
	due, _ = l.SpoolDue(2, 10)
	if len(due) != 1 || due[0].MsgID != "bb22" || due[0].Sats != 10 || due[0].SurchargeSats != 0 {
		t.Fatalf("insufficient must leave the reserve untouched: %+v", due)
	}
}
