package core

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

// BCC delivery: every BCC recipient gets an own envelope, but NO payload
// headers ever contain a Bcc key or the BCC address (blind copy is blind).
func TestComposeAndSendBcc(t *testing.T) {
	senderPriv, _ := btcec.NewPrivateKey()
	privB, _ := btcec.NewPrivateKey()
	privD, _ := btcec.NewPrivateKey()
	pubs := map[string]string{
		"bob":  hex.EncodeToString(privB.PubKey().SerializeCompressed()),
		"dave": hex.EncodeToString(privD.PubKey().SerializeCompressed()),
	}
	srv, sends, mu := fanoutFixture(t, pubs, "")
	c := NewClient(&Config{Relay: srv.URL, Name: "alice"}, senderPriv)

	res, err := ComposeAndSend(context.Background(), c, senderPriv, ComposeOpts{
		To: "bob", Bcc: []string{"dave", "bob", "DAVE"}, // dupes dedupe into the fan-out
		Subject: "s", Body: "b",
	})
	if err != nil {
		t.Fatalf("ComposeAndSend: %v", err)
	}
	if len(res.Results) != 2 || !res.Results[0].OK || !res.Results[1].OK {
		t.Fatalf("results = %+v, want bob+dave ok", res.Results)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*sends) != 2 || (*sends)[0].to != "bob" || (*sends)[1].to != "dave" {
		t.Fatalf("fan-out sends = %+v, want [bob dave] (bcc delivered, deduped)", *sends)
	}

	for i, tc := range []struct {
		name string
		priv *btcec.PrivateKey
	}{{"bob", privB}, {"dave", privD}} {
		_, p := decodePayload(t, (*sends)[i].body, tc.priv)
		h, _ := p["headers"].(map[string]any)
		if _, ok := h["Bcc"]; ok {
			t.Fatalf("%s headers must never carry Bcc: %v", tc.name, h)
		}
		if h["To"] != "bob" {
			t.Fatalf("%s headers = %v, want To=bob only", tc.name, h)
		}
		// the BCC address must not leak anywhere in the payload — not in
		// headers, body or subject
		raw, _ := json.Marshal(p)
		if strings.Contains(string(raw), "dave") {
			t.Fatalf("%s payload leaks the BCC address: %s", tc.name, raw)
		}
	}
}

// BCC-only duplicates of To/Cc recipients produce no extra envelope.
func TestComposeAndSendBccDedupAgainstVisible(t *testing.T) {
	senderPriv, _ := btcec.NewPrivateKey()
	privB, _ := btcec.NewPrivateKey()
	pubs := map[string]string{"bob": hex.EncodeToString(privB.PubKey().SerializeCompressed())}
	srv, sends, mu := fanoutFixture(t, pubs, "")
	c := NewClient(&Config{Relay: srv.URL, Name: "alice"}, senderPriv)

	if _, err := ComposeAndSend(context.Background(), c, senderPriv, ComposeOpts{
		To: "bob", Cc: "bob", Bcc: []string{"BOB"}, Subject: "s", Body: "b",
	}); err != nil {
		t.Fatalf("ComposeAndSend: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*sends) != 1 || (*sends)[0].to != "bob" {
		t.Fatalf("sends = %+v, want exactly one bob", *sends)
	}
	_, p := decodePayload(t, (*sends)[0].body, privB)
	h, _ := p["headers"].(map[string]any)
	if _, ok := h["Cc"]; ok {
		t.Fatalf("deduped Cc must not appear: %v", h)
	}
}
