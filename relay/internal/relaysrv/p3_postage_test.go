// Porto-Reziprozität P3 + P2-I03 + P1-I02:
// - Local delivery reciprocity & VIP override (T3/T8, §3.5)
// - Per-account postage override API GET/POST /v1/settings/postage (E4 cap 100 EUR)
// - Profile peer-proxy X-Relay-Secret forwarding (P2-I03, F-06)
// - Profile rate_meur_per_btc exposure (P1-I02)
// - Admin overview unclaimed_postage + postage_meur + POST /v1/admin/postage
package relaysrv

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/lm1/envelope"
	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/ledger"
	"github.com/lightningmail/relay/internal/postage"
	"github.com/lightningmail/relay/internal/rates"
)

func p3AuthHeader(req *http.Request, tok string) {
	req.Header.Set("Auth"+"orization", "Bearer "+tok)
}

func p3SignedEnv(t *testing.T, senderPriv *btcec.PrivateKey, recipPub [33]byte, signup bool) []byte {
	t.Helper()
	var msgID [32]byte
	if _, err := rand.Read(msgID[:]); err != nil {
		t.Fatal(err)
	}
	env := &envelope.Envelope{
		MsgID:             msgID,
		RecipientHash:     sha256.Sum256(recipPub[:]),
		SenderPubkey:      crypto.PublicBytes(senderPriv),
		Timestamp:         time.Now().Unix(),
		PayloadCiphertext: make([]byte, 40),
		Signup:            signup,
	}
	sig, err := crypto.SignEnvelope(env, senderPriv)
	if err != nil {
		t.Fatal(err)
	}
	env.Signature = sig
	bin, err := env.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestP3LocalReciprocityAndOverride(t *testing.T) {
	// 100,000 EUR/BTC (100,000,000 meur/BTC) → 1 EUR-cent (10 meur) = 10 sats;
	// 2 ct (20 meur) = 20 sats; 100 EUR (100,000 meur) = 100,000 sats.
	yamlCfg := fmt.Sprintf(`
name: localtest
listen_addr: 127.0.0.1:0
data_dir: %s
lnd:
  rpc_host: 127.0.0.1:1
  tls_cert_path: /nonexistent
  macaroon_path: /nonexistent
postage:
  foreign_sats: 10
  foreign_meur: 20
rates:
  manual_eur_per_btc: 100000
`, t.TempDir())
	cfg, err := config.ParseConfig([]byte(yamlCfg))
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	feed := rates.NewFeed("", cfg.Rates.ManualEurPerBtc)
	srv := New(cfg, l, nil, postage.New(cfg, feed), feed)
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)

	alicePriv, _ := crypto.GenerateKeyPair()
	bobPriv, _ := crypto.GenerateKeyPair()
	alicePub := crypto.PublicBytes(alicePriv)
	bobPub := crypto.PublicBytes(bobPriv)

	if _, err := l.CreateAccount("alice", alicePub[:], 0); err != nil {
		t.Fatal(err)
	}
	if _, err := l.CreateAccount("bob", bobPub[:], 0); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyDelta("alice", 50_000_000, ledger.KindTopup, "init-alice"); err != nil { // 50k sats
		t.Fatal(err)
	}
	if err := l.ApplyDelta("bob", 200_000_000, ledger.KindTopup, "init-bob"); err != nil { // 200k sats
		t.Fatal(err)
	}
	aliceTok := "tok-alice-p3"
	bobTok := "tok-bob-p3"
	if err := l.StoreToken(aliceTok, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := l.StoreToken(bobTok, "bob"); err != nil {
		t.Fatal(err)
	}

	call := func(method, path, tok string, body []byte) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			p3AuthHeader(req, tok)
		}
		if len(body) > 0 && strings.HasPrefix(path, "/v1/settings") {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. E4 cap enforcement on POST /v1/settings/postage
	if code, _ := call("POST", "/v1/settings/postage", bobTok, []byte(`{"postage_meur":100001}`)); code != 400 {
		t.Fatalf("expected 400 above 100 EUR cap, got %d", code)
	}
	if code, _ := call("POST", "/v1/settings/postage", bobTok, []byte(`{"postage_meur":-1}`)); code != 400 {
		t.Fatalf("expected 400 on negative override, got %d", code)
	}
	// Bob sets 100 EUR VIP override (T3)
	code, out := call("POST", "/v1/settings/postage", bobTok, []byte(`{"postage_meur":100000}`))
	if code != 200 || out["postage_meur"] != float64(100000) || out["required_sats"] != float64(100000) || out["basis"] != "override" {
		t.Fatalf("set VIP override: code=%d out=%v", code, out)
	}
	// GET /v1/settings/postage reflects it + rate_meur_per_btc
	code, out = call("GET", "/v1/settings/postage", bobTok, nil)
	if code != 200 || out["postage_meur"] != float64(100000) || out["rate_meur_per_btc"] != float64(100_000_000) {
		t.Fatalf("get postage setting: code=%d out=%v", code, out)
	}

	// 2. Profile exposes required_sats + rate_meur_per_btc (P1-I02)
	code, out = call("GET", "/v1/profile/bob", "", nil)
	if code != 200 || out["required_sats"] != float64(100000) || out["rate_meur_per_btc"] != float64(100_000_000) {
		t.Fatalf("profile bob: code=%d out=%v", code, out)
	}

	// 3. Alice (50k sats) cannot afford Bob's 100k sats VIP price → 402 with required_sats
	code, out = call("POST", "/v1/send?to=bob@localtest", aliceTok, p3SignedEnv(t, alicePriv, bobPub, false))
	if code != 402 || out["required_sats"] != float64(100000) {
		t.Fatalf("expected 402 required_sats=100000, got %d %v", code, out)
	}

	// 4. Top up Alice and send with 500 sat tip → pays 100,500 sats, memory = 100,000 (basis only, E2)
	if err := l.ApplyDelta("alice", 200_000_000, ledger.KindTopup, "topup-p3"); err != nil {
		t.Fatal(err)
	}
	aliceBefore, _ := l.GetAccount("alice")
	bobBefore, _ := l.GetAccount("bob")
	code, out = call("POST", "/v1/send?to=bob@localtest&tip_sats=500", aliceTok, p3SignedEnv(t, alicePriv, bobPub, false))
	if code != 202 || out["required_sats"] != float64(100000) || out["surcharge_sats"] != float64(500) {
		t.Fatalf("alice->bob VIP send: code=%d out=%v", code, out)
	}
	aliceAfter, _ := l.GetAccount("alice")
	bobAfter, _ := l.GetAccount("bob")
	if got := (aliceBefore.BalanceMsat - aliceAfter.BalanceMsat) / 1000; got != 100500 {
		t.Fatalf("alice debit = %d sats, want 100500", got)
	}
	if got := (bobAfter.BalanceMsat - bobBefore.BalanceMsat) / 1000; got != 100500 {
		t.Fatalf("bob credit = %d sats, want 100500", got)
	}

	// 5. T8 Reciprocity: Bob replies to Alice (Alice's default is 20 sats, but Alice paid Bob 100,000)
	bobBefore = bobAfter
	code, out = call("POST", "/v1/send?to=alice@localtest", bobTok, p3SignedEnv(t, bobPriv, alicePub, false))
	if code != 202 || out["required_sats"] != float64(100000) {
		t.Fatalf("bob->alice reciprocity reply: code=%d out=%v", code, out)
	}
	bobAfter, _ = l.GetAccount("bob")
	if got := (bobBefore.BalanceMsat - bobAfter.BalanceMsat) / 1000; got != 100000 {
		t.Fatalf("bob reciprocity debit = %d sats, want 100000", got)
	}

	// 6. Ratchet down (T2): fresh peer Carol pays Bob's 1000-sat override,
	// Bob clears override before replying → Carol's next mail pays 20 sats
	// (ratcheting lastPaid[carol][bob] down), so Bob's reply pays 20 sats.
	carolPriv, _ := crypto.GenerateKeyPair()
	carolPub := crypto.PublicBytes(carolPriv)
	if _, err := l.CreateAccount("carol", carolPub[:], 0); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyDelta("carol", 50_000_000, ledger.KindTopup, "init-carol"); err != nil {
		t.Fatal(err)
	}
	carolTok := "tok-carol-p3"
	if err := l.StoreToken(carolTok, "carol"); err != nil {
		t.Fatal(err)
	}
	if code, _ := call("POST", "/v1/settings/postage", bobTok, []byte(`{"postage_meur":1000}`)); code != 200 {
		t.Fatalf("set 1 EUR override: %d", code)
	}
	code, out = call("POST", "/v1/send?to=bob@localtest", carolTok, p3SignedEnv(t, carolPriv, bobPub, false))
	if code != 202 || out["required_sats"] != float64(1000) {
		t.Fatalf("carol->bob override: code=%d out=%v", code, out)
	}
	if code, _ := call("POST", "/v1/settings/postage", bobTok, []byte(`{"postage_meur":0}`)); code != 200 {
		t.Fatalf("clear override: %d", code)
	}
	code, out = call("POST", "/v1/send?to=bob@localtest", carolTok, p3SignedEnv(t, carolPriv, bobPub, false))
	if code != 202 || out["required_sats"] != float64(20) {
		t.Fatalf("carol->bob after clear: code=%d out=%v", code, out)
	}
	code, out = call("POST", "/v1/send?to=carol@localtest", bobTok, p3SignedEnv(t, bobPriv, carolPub, false))
	if code != 202 || out["required_sats"] != float64(20) {
		t.Fatalf("bob->carol ratchet down: code=%d out=%v", code, out)
	}
}

func TestP3ProfileProxyForwardsSecret(t *testing.T) {
	// Target relay beta: public_rpm=1 so anonymous calls hit 429 on the 2nd request;
	// only requests carrying X-Relay-Secret bypass the bucket (P2-I03 / F-06).
	betaYAML := fmt.Sprintf(`
name: beta
listen_addr: 127.0.0.1:0
data_dir: %s
lnd:
  rpc_host: 127.0.0.1:1
  tls_cert_path: /nonexistent
  macaroon_path: /nonexistent
postage:
  foreign_sats: 15
rates:
  public_rpm: 1
relay_secret: peer-shared-secret
`, t.TempDir())
	betaCfg, err := config.ParseConfig([]byte(betaYAML))
	if err != nil {
		t.Fatal(err)
	}
	betaL, _ := ledger.Open(":memory:")
	t.Cleanup(func() { betaL.Close() })
	bobPriv, _ := crypto.GenerateKeyPair()
	bobPub := crypto.PublicBytes(bobPriv)
	if _, err := betaL.CreateAccount("bob", bobPub[:], 0); err != nil {
		t.Fatal(err)
	}
	betaSrv := New(betaCfg, betaL, nil, postage.New(betaCfg, nil), rates.NewFeed("", 0))
	betaTS := httptest.NewServer(betaSrv.routes())
	t.Cleanup(betaTS.Close)

	// Local relay alpha proxies to beta with configured token.
	alphaYAML := fmt.Sprintf(`
name: alpha
listen_addr: 127.0.0.1:0
data_dir: %s
lnd:
  rpc_host: 127.0.0.1:1
  tls_cert_path: /nonexistent
  macaroon_path: /nonexistent
postage:
  foreign_sats: 10
peers:
  - name: beta
    url: %s
    token: peer-shared-secret
    node_pubkey: %s
`, t.TempDir(), betaTS.URL, "02"+strings.Repeat("ab", 32))
	alphaCfg, err := config.ParseConfig([]byte(alphaYAML))
	if err != nil {
		t.Fatal(err)
	}
	alphaL, _ := ledger.Open(":memory:")
	t.Cleanup(func() { alphaL.Close() })
	alphaSrv := New(alphaCfg, alphaL, nil, postage.New(alphaCfg, nil), rates.NewFeed("", 0))
	alphaTS := httptest.NewServer(alphaSrv.routes())
	t.Cleanup(alphaTS.Close)

	// Exhaust beta's anonymous 1-RPM bucket directly first.
	r1, err := http.Get(betaTS.URL + "/v1/profile/bob")
	if err != nil || r1.StatusCode != 200 {
		t.Fatalf("first direct anon call: err=%v status=%v", err, r1)
	}
	r1.Body.Close()
	r2, err := http.Get(betaTS.URL + "/v1/profile/bob")
	if err != nil || r2.StatusCode != 429 {
		t.Fatalf("second direct anon call should hit 429, got err=%v status=%d", err, r2.StatusCode)
	}
	r2.Body.Close()

	// Proxied calls through alpha must still succeed (200) because X-Relay-Secret is forwarded.
	for i := 0; i < 3; i++ {
		resp, err := http.Get(alphaTS.URL + "/v1/profile/bob@beta")
		if err != nil {
			t.Fatalf("proxy call %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("proxy call %d: status=%d, want 200 (P2-I03 secret bypass)", i, resp.StatusCode)
		}
	}
}

func TestP3AdminUnclaimedAndPostage(t *testing.T) {
	srv, ts := adminServer(t)
	tok := admLogin(t, ts)

	alicePriv, _ := crypto.GenerateKeyPair()
	alicePub := crypto.PublicBytes(alicePriv)
	if _, err := srv.ledger.CreateAccount("alice", alicePub[:], 100_000); err != nil {
		t.Fatal(err)
	}
	if err := srv.ledger.LogUnclaimed("rhash-p3-1", 5000, 10000, []byte{0xde, 0xad}, "msgid-p3-1"); err != nil {
		t.Fatal(err)
	}

	// Cap check on admin endpoint
	if code, _ := admCall(t, "POST", ts.URL+"/v1/admin/postage", tok, map[string]any{"name": "alice", "postage_meur": 100001}); code != 400 {
		t.Fatalf("admin postage cap: got %d, want 400", code)
	}
	// Set override via admin
	if code, out := admCall(t, "POST", ts.URL+"/v1/admin/postage", tok, map[string]any{"name": "alice", "postage_meur": 5000}); code != 200 || out["postage_meur"] != float64(5000) {
		t.Fatalf("admin set postage: %d %v", code, out)
	}

	// Overview includes unclaimed + postage_meur
	code, ov := admCall(t, "GET", ts.URL+"/v1/admin/overview", tok, nil)
	if code != 200 {
		t.Fatalf("overview: %d %v", code, ov)
	}
	if ov["unclaimed_count"] != float64(1) || ov["unclaimed_msat"] != float64(5000) {
		t.Fatalf("overview unclaimed totals: %v", ov)
	}
	unclaimed, _ := ov["unclaimed"].([]any)
	if len(unclaimed) != 1 {
		t.Fatalf("overview unclaimed list len=%d, want 1", len(unclaimed))
	}
	accts, _ := ov["accounts"].([]any)
	if len(accts) != 1 || accts[0].(map[string]any)["postage_meur"] != float64(5000) {
		t.Fatalf("overview accounts postage_meur: %v", accts)
	}
}
