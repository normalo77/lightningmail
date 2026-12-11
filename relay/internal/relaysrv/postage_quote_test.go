// Porto-Reziprozität P1: profile quote (?from=/?signup= → required_sats),
// X-Relay-Secret 429-bypass (E1/F-06) and the settled-send memory write
// (E2: basis only — tip and welcome advance stay out).
package relaysrv

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/lm1/envelope"
	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/ledger"
	"github.com/lightningmail/relay/internal/postage"
	"github.com/lightningmail/relay/internal/rates"
)

const quoteTestYAML = `
name: relaytest
listen_addr: 127.0.0.1:0
data_dir: %s
lnd:
  rpc_host: 127.0.0.1:1
  tls_cert_path: /nonexistent
  macaroon_path: /nonexistent
postage:
  foreign_sats: 10
  foreign_meur: 20
relay_secret: test-secret
rates:
  manual_eur_per_btc: 50000
  public_rpm: 100
`

// quoteSetup: 20 meur at 50,000 EUR/BTC → foreign 40 sats, welcome 120 sats.
func quoteSetup(t *testing.T) (*Server, *ledger.Ledger, string, *ledger.Account, [33]byte) {
	t.Helper()
	yaml := strings.Replace(quoteTestYAML, "%s", t.TempDir(), 1)
	cfg, err := config.ParseConfig([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	feed := rates.NewFeed("", 50_000)
	srv := New(cfg, l, nil, postage.New(cfg, feed), feed)
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)

	alicePriv, _ := crypto.GenerateKeyPair()
	alicePub := crypto.PublicBytes(alicePriv)
	bobPub := make([]byte, 33)
	bobPub[0] = 0x03
	rand.Read(bobPub[1:])
	bob, err := l.CreateAccount("bob", bobPub, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.CreateAccount("alice", alicePub[:], 0); err != nil {
		t.Fatal(err)
	}
	return srv, l, ts.URL, bob, alicePub
}

func getProfile(t *testing.T, url, path string, headers map[string]string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("GET", url+path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func num(m map[string]any, key string) int64 {
	v, _ := m[key].(float64)
	return int64(v)
}

func TestProfileQuoteFromAndSignup(t *testing.T) {
	_, l, url, bob, alicePub := quoteSetup(t)
	alicePubHex := hex.EncodeToString(alicePub[:])

	// stranger default: 40 sats, existing fields untouched
	code, body := getProfile(t, url, "/v1/profile/bob", nil)
	if code != 200 {
		t.Fatalf("profile: %d %v", code, body)
	}
	if num(body, "required_sats") != 40 || body["basis"] != "default" || num(body, "override_meur") != 0 {
		t.Fatalf("stranger quote: %v", body)
	}
	if num(body, "foreign_sats") != 40 || num(body, "welcome_sats") != 120 || body["pubkey"] == nil || body["address"] != "bob" {
		t.Fatalf("legacy fields broken: %v", body)
	}

	// VIP override 100 € → 200,000 sats at 50k EUR/BTC
	if err := l.SetPostageOverride("bob", 100_000); err != nil {
		t.Fatal(err)
	}
	_, body = getProfile(t, url, "/v1/profile/bob", nil)
	if num(body, "required_sats") != 200_000 || body["basis"] != "override" || num(body, "override_meur") != 100_000 {
		t.Fatalf("override quote: %v", body)
	}

	// signup → 3× override (E2 service-registration advance) = 600,000 sats
	_, body = getProfile(t, url, "/v1/profile/bob?signup=1", nil)
	if num(body, "required_sats") != 600_000 || body["basis"] != "override" {
		t.Fatalf("signup quote: %v", body)
	}

	// reciprocity: bob's relay last paid alice 300,000 sats → alice's next
	// letter to bob requires ≥ that (memory wins over the 200,000-sat override)
	if err := l.SetPeerPostage(bob.ID, sha256.Sum256(alicePub[:]), 300_000_000); err != nil {
		t.Fatal(err)
	}
	_, body = getProfile(t, url, "/v1/profile/bob?from="+alicePubHex, nil)
	if num(body, "required_sats") != 300_000 || body["basis"] != "reciprocity" {
		t.Fatalf("from-pubkey quote: %v", body)
	}
	// from=<local account name> resolves to the same hash
	_, body = getProfile(t, url, "/v1/profile/bob?from=alice", nil)
	if num(body, "required_sats") != 300_000 || body["basis"] != "reciprocity" {
		t.Fatalf("from-name quote: %v", body)
	}
	// unknown / foreign sender → stranger default (override 200,000)
	for _, from := range []string{"eve", "eve@foreign.example", "deadbeef"} {
		_, body = getProfile(t, url, "/v1/profile/bob?from="+from, nil)
		if num(body, "required_sats") != 200_000 || body["basis"] != "override" {
			t.Fatalf("from=%s must fall back to stranger pricing: %v", from, body)
		}
	}
	// signup + memory: memory is NOT tripled (E2) → 3× override (600,000) wins
	_, body = getProfile(t, url, "/v1/profile/bob?from="+alicePubHex+"&signup=1", nil)
	if num(body, "required_sats") != 600_000 {
		t.Fatalf("signup+memory quote: %v", body)
	}
}

func TestProfileQuoteRelaySecretBypassesRateLimit(t *testing.T) {
	_, _, url, _, _ := quoteSetup(t)
	seen429 := false
	for i := 0; i < 150; i++ { // public_rpm=100 → anonymous bucket must run dry
		code, _ := getProfile(t, url, "/v1/profile/bob", nil)
		if code == 429 {
			seen429 = true
			break
		}
		if code != 200 {
			t.Fatalf("anon request %d: %d", i, code)
		}
	}
	if !seen429 {
		t.Fatal("anonymous budget never hit 429")
	}
	// E1/F-06: authenticated peer relays skip the bucket (Tor peers share
	// the 127.0.0.1 key — price discovery must not starve them)
	code, body := getProfile(t, url, "/v1/profile/bob", map[string]string{"X-Relay-Secret": "test-secret"})
	if code != 200 || num(body, "required_sats") != 40 {
		t.Fatalf("peer bypass: %d %v", code, body)
	}
	code, _ = getProfile(t, url, "/v1/profile/bob", map[string]string{"X-Relay-Secret": "wrong"})
	if code != 429 {
		t.Fatalf("wrong secret must stay rate-limited: %d", code)
	}
}

// --- memory write on settled sends (E2: basis without tip/welcome) ---

func TestSendSettledWritesBasisMemoryWithoutTip(t *testing.T) {
	f := spoolSetup(t) // foreign_sats 10, welcome 30, peer beta + fakeKeysend
	alice, err := f.l.GetAccount("alice")
	if err != nil {
		t.Fatal(err)
	}

	envBin, _ := f.signedEnv(t)
	code, body := f.post(t, "/v1/send?to=bob@beta&tip_sats=100", "tok-a", envBin)
	if code != 202 || body["status"] != "settled" {
		t.Fatalf("send: %d %v", code, body)
	}
	ms, ok, err := f.l.GetPeerPostage(alice.ID, f.bobRecipH)
	if err != nil || !ok || ms != 10_000 {
		t.Fatalf("memory after tip-send: %d/%v/%v, want 10000/true/nil (tip must NOT enter memory)", ms, ok, err)
	}
}

func TestSendSignupMemoryIsForeignEquivalent(t *testing.T) {
	f := spoolSetup(t)
	alice, _ := f.l.GetAccount("alice")

	// signup envelope: pays welcome (30 sats) but memory stores the BASIS (10)
	var msgID [32]byte
	rand.Read(msgID[:])
	env := &envelope.Envelope{
		RecipientHash:     f.bobRecipH,
		MsgID:             msgID,
		SenderPubkey:      f.alicePub,
		Timestamp:         time.Now().Unix(),
		PayloadCiphertext: make([]byte, 40),
		Signup:            true,
	}
	sig, err := crypto.SignEnvelope(env, f.alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	env.Signature = sig
	envBin, err := env.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin)
	if code != 202 || body["status"] != "settled" {
		t.Fatalf("signup send: %d %v", code, body)
	}
	ms, ok, _ := f.l.GetPeerPostage(alice.ID, f.bobRecipH)
	if !ok || ms != 10_000 {
		t.Fatalf("signup memory: %d/%v, want 10000/true (welcome advance must NOT enter memory)", ms, ok)
	}
}

func TestSpooledSendWritesNoMemory(t *testing.T) {
	f := spoolSetup(t)
	f.failKeysend = true // peer down → spool, NOT settled
	alice, _ := f.l.GetAccount("alice")
	envBin, _ := f.signedEnv(t)
	code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin)
	if code != 202 || body["status"] != "pending" {
		t.Fatalf("spool send: %d %v", code, body)
	}
	if _, ok, _ := f.l.GetPeerPostage(alice.ID, f.bobRecipH); ok {
		t.Fatal("spool enqueue must NOT write memory (settled-only rule; TickSpool write is P2)")
	}
}

func TestLocalSendWritesMemory(t *testing.T) {
	// single-relay setup (no peers): DeliverLocal path must write the same
	// basis-only memory (P1 preparation for P3 local reciprocity).
	yaml := fmt.Sprintf(`
name: relaytest
listen_addr: 127.0.0.1:0
data_dir: %s
lnd:
  rpc_host: 127.0.0.1:1
  tls_cert_path: /nonexistent
  macaroon_path: /nonexistent
postage:
  foreign_sats: 10
`, t.TempDir())
	cfg, err := config.ParseConfig([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	l, _ := ledger.Open(":memory:")
	defer l.Close()
	alicePriv, _ := crypto.GenerateKeyPair()
	alicePub := crypto.PublicBytes(alicePriv)
	bobPriv, _ := crypto.GenerateKeyPair()
	bobPub := crypto.PublicBytes(bobPriv)
	if _, err := l.CreateAccount("alice", alicePub[:], 0); err != nil {
		t.Fatal(err)
	}
	bob, err := l.CreateAccount("bob", bobPub[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.StoreToken("tok-a", "alice")
	_ = l.ApplyDelta("alice", 1_000_000, ledger.KindTopup, "faucet")
	srv := New(cfg, l, nil, postage.New(cfg, nil), rates.NewFeed("", 0))
	ts := httptest.NewServer(srv.routes())
	defer ts.Close()

	var msgID [32]byte
	rand.Read(msgID[:])
	env := &envelope.Envelope{
		RecipientHash:     bob.RecipientHash,
		MsgID:             msgID,
		SenderPubkey:      alicePub,
		Timestamp:         time.Now().Unix(),
		PayloadCiphertext: make([]byte, 40),
	}
	sig, _ := crypto.SignEnvelope(env, alicePriv)
	env.Signature = sig
	envBin, _ := env.MarshalBinary()

	req, _ := http.NewRequest("POST", ts.URL+"/v1/send?tip_sats=5", bytes.NewReader(envBin))
	req.Header.Set("Authorization", "Bearer"+" "+"tok-a")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 202 {
		t.Fatalf("local send: %d", resp.StatusCode)
	}
	alice, _ := l.GetAccount("alice")
	ms, ok, _ := l.GetPeerPostage(alice.ID, bob.RecipientHash)
	if !ok || ms != 10_000 {
		t.Fatalf("local memory: %d/%v, want 10000/true (tip excluded)", ms, ok)
	}
}
