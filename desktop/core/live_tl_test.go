package core

// Live regtest E2E for the Etappe TL timelock post through the DESKTOP send
// path, gated behind LM_LIVE_RELAY (offline `go test ./...` skips it).
// On dev-sandbox:
//
//	LM_LIVE_RELAY=http://127.0.0.1:8443 go test ./core/ -run TestLiveNotBeforeHold -v
//
// Mirrors client/test/tl-hold-test.mts: future NotBefore -> envelope tag 0x0B
// -> mailbox.hold_until -> inbox filter withholds the letter -> sqlite time
// travel releases it. Disposable accounts only (regtest faucet credits them).

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightningmail/lm1/crypto"
)

// sqlProbe runs one sqlite statement via python3 (CT has no sqlite3 CLI).
// Statement + params ride env vars so no quotes ever enter the shell string.
func sqlProbe(t *testing.T, db, query string, params map[string]string) string {
	t.Helper()
	cmd := exec.Command("python3", "-c", `import sqlite3,os
c = sqlite3.connect(os.environ["DB"])
b = {k.lower(): v for k, v in os.environ.items() if k.startswith("P")}
print(c.execute(os.environ["Q"], b).fetchall())
c.commit()`)
	cmd.Env = append(os.Environ(), "DB="+db, "Q="+query)
	for k, v := range params {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sqlite probe: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestLiveNotBeforeHold(t *testing.T) {
	relay := os.Getenv("LM_LIVE_RELAY")
	if relay == "" {
		t.Skip("set LM_LIVE_RELAY (e.g. http://127.0.0.1:8443) to run the live regtest timelock E2E")
	}
	db := os.Getenv("LM_LIVE_DB")
	if db == "" {
		db = "/var/lib/bmail/alpha/ledger.db"
	}
	domain := os.Getenv("LM_LIVE_DOMAIN")
	if domain == "" {
		domain = "alpha"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	sfx := liveSuffix(t)
	nameA, nameB := "tla"+sfx, "tlb"+sfx
	privA, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privB, _ := crypto.GenerateKeyPair()
	for _, p := range []struct {
		name string
		priv *btcec.PrivateKey
	}{{nameA, privA}, {nameB, privB}} {
		pub := crypto.PublicBytes(p.priv)
		cl := NewClient(&Config{Relay: relay, Name: p.name}, p.priv)
		if err := cl.RegisterAccount(ctx, hex.EncodeToString(pub[:])); err != nil {
			t.Fatalf("create account %s: %v", p.name, err)
		}
	}
	sender := NewClient(&Config{Relay: relay, Name: nameA}, privA)
	if err := sender.Auth(ctx); err != nil {
		t.Fatalf("sender auth: %v", err)
	}

	// 1) future not_before: relay stores the letter but the inbox filter hides it
	future := time.Now().Add(time.Hour).Unix()
	subject := "tl-desk-" + sfx
	res, err := ComposeAndSend(ctx, sender, privA, ComposeOpts{
		To: nameB + "@" + domain, From: nameA, Subject: subject,
		Body: "letter from the future, sent by lmdesk core", NotBefore: future,
	})
	if err != nil {
		t.Fatalf("ComposeAndSend: %v", err)
	}
	t.Logf("held letter sent msg_id=%s… status=%q", res.MsgID[:12], res.Status)
	time.Sleep(3 * time.Second) // keysend settle + ingest

	got := sqlProbe(t, db,
		`SELECT m.hold_until FROM mailbox m JOIN account a ON a.id=m.account_id WHERE a.name=:p1`,
		map[string]string{"P1": nameB})
	if want := fmt.Sprintf("[(%d,)]", future); got != want {
		t.Fatalf("mailbox.hold_until = %s, want %s", got, want)
	}
	t.Logf("DB: mailbox.hold_until = %d (now+%dh) — tag 0x0B survived the wire", future, 1)

	recv := NewClient(&Config{Relay: relay, Name: nameB}, privB)
	if err := recv.Auth(ctx); err != nil {
		t.Fatalf("receiver auth: %v", err)
	}
	for i := 0; i < 4; i++ {
		page, err := recv.Inbox(ctx, 0, 50)
		if err != nil {
			t.Fatalf("inbox: %v", err)
		}
		for _, m := range page.Messages {
			if mail, derr := DecodeMail(privB, m); derr == nil && mail.Subject == subject {
				t.Fatalf("held letter visible in inbox while hold_until is in the future")
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Log("inbox filter: held letter NOT visible (4 polls over ~8s)")

	// 2) sqlite time travel releases the letter
	sqlProbe(t, db,
		`UPDATE mailbox SET hold_until=:p1 WHERE account_id=(SELECT id FROM account WHERE name=:p2)`,
		map[string]string{"P1": fmt.Sprint(time.Now().Unix() - 60), "P2": nameB})
	mail := waitForMail(t, relay, nameB, privB, subject)
	if mail.Body != "letter from the future, sent by lmdesk core" {
		t.Fatalf("released body = %q", mail.Body)
	}
	t.Log("live timelock E2E OK: sent -> held (DB + inbox filter) -> released -> decrypted intact")
}
