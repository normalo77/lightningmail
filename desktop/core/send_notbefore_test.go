package core

// Etappe TL parity with client/src/send.ts: ComposeOpts.NotBefore must ride as
// envelope tag 0x0B (signed wire field), 0 must omit the tag, and the
// encrypted payload itself must never carry the timelock.

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/lm1/envelope"
)

func TestComposeAndSendNotBefore(t *testing.T) {
	senderPriv, _ := btcec.NewPrivateKey()
	privB, _ := btcec.NewPrivateKey()
	pubs := map[string]string{"bob": hex.EncodeToString(privB.PubKey().SerializeCompressed())}
	srv, sends, mu := fanoutFixture(t, pubs, "")
	c := NewClient(&Config{Relay: srv.URL, Name: "alice"}, senderPriv)

	future := time.Now().Add(time.Hour).Unix()
	for _, tc := range []struct {
		name      string
		notBefore int64
		want      int64
	}{
		{"future stamp rides as tag 0x0B", future, future},
		{"zero omits the tag", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			*sends = (*sends)[:0]
			mu.Unlock()
			if _, err := ComposeAndSend(context.Background(), c, senderPriv, ComposeOpts{
				To: "bob", Subject: "s", Body: "b", NotBefore: tc.notBefore,
			}); err != nil {
				t.Fatalf("ComposeAndSend: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(*sends) != 1 {
				t.Fatalf("sends = %d, want 1", len(*sends))
			}
			env, err := envelope.Decode((*sends)[0].body)
			if err != nil {
				t.Fatalf("envelope decode: %v", err)
			}
			if env.NotBefore != tc.want {
				t.Fatalf("envelope NotBefore = %d, want %d", env.NotBefore, tc.want)
			}
			// the tag is inside the signed data — the BIP340 signature covers it
			if err := crypto.VerifyEnvelope(env, env.SenderPubkey[:], env.Signature); err != nil {
				t.Fatalf("envelope signature (covers tag 0x0B): %v", err)
			}
			_, p := decodePayload(t, (*sends)[0].body, privB)
			if _, ok := p["notBefore"]; ok {
				t.Fatalf("payload must not carry the timelock: %v", p)
			}
		})
	}
}
