// Porto-Reziprozität P2: sender quote-before-send (empfänger-autoritativ),
// E3-Differenzierung (404-Fallback vs. Timeout/5xx-Spool), Spool-Accounting
// mit surcharge_sats-Trennung + TickSpool-Nachbuchung/Memory (F-02),
// Dead-Letter-Refund und der rejected-underpaid-Outbox-Marker (§3.2).
// Test-Matrix T1/T2/T5/T12/T13/T16 + P1-I01-Invariante (Sats-Surcharge==Basis).
package relaysrv

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/lm1/envelope"
	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/ledger"
	"github.com/lightningmail/relay/internal/lnclient"
	"github.com/lightningmail/relay/internal/postage"
	"github.com/lightningmail/relay/internal/rates"
)

const p2TestYAML = `
name: relaytest
listen_addr: 127.0.0.1:0
data_dir: %s
lnd:
  rpc_host: 127.0.0.1:1
  tls_cert_path: /nonexistent
  macaroon_path: /nonexistent
postage:
  foreign_sats: 10
relay_secret: test-secret
`

const p2TopupMsat = int64(1_000_000_000) // Startguthaben pro Account (msat)

type p2Fixture struct {
	srv       *Server
	l         *ledger.Ledger
	url       string
	alicePriv *btcec.PrivateKey
	alicePub  [33]byte
	bobID     int64
	bobRecipH [32]byte

	failKeysend atomic.Bool
	delivered   atomic.Int64
	lastAmt     atomic.Int64

	// programmable peer-relay behavior: quote | old404 | old200 | 500 | timeout
	peerMode     atomic.Value
	peerRequired atomic.Int64
	peerBase     atomic.Int64
}

func (f *p2Fixture) setQuote(required, base int64) {
	f.peerMode.Store("quote")
	f.peerRequired.Store(required)
	f.peerBase.Store(base)
}

func p2Setup(t *testing.T) *p2Fixture {
	t.Helper()
	peerPub, _ := crypto.GenerateKeyPair()
	peerPubB := crypto.PublicBytes(peerPub)

	f := &p2Fixture{}
	f.setQuote(100, 100)

	peerRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/profile/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch f.peerMode.Load().(string) {
		case "old404": // Alt-Relay ohne P1-Erweiterung → E3-Fallback
			w.WriteHeader(404)
			io.WriteString(w, `{"error":"not found"}`)
		case "old200": // Alt-Relay: Profil, aber ohne required_sats
			io.WriteString(w, `{"address":"bob","foreign_sats":7,"welcome_sats":21}`)
		case "500":
			http.Error(w, `{"error":"down"}`, 500)
		case "timeout": // länger als das 5s-Clearnet-Budget von fetchPeerQuote
			time.Sleep(6 * time.Second)
			io.WriteString(w, `{"required_sats":10,"required_base_sats":10}`)
		default:
			json.NewEncoder(w).Encode(map[string]any{
				"foreign_sats": 10, "welcome_sats": 30,
				"required_sats": f.peerRequired.Load(), "required_base_sats": f.peerBase.Load(),
			})
		}
	}))
	t.Cleanup(peerRelay.Close)

	yaml := strings.Replace(p2TestYAML, "%s", t.TempDir(), 1) +
		"\npeers:\n  - name: beta\n    url: " + peerRelay.URL + "\n    node_pubkey: " +
		hex.EncodeToString(peerPubB[:]) + "\n"
	cfg, err := config.ParseConfig([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f.l = l

	f.alicePriv, _ = crypto.GenerateKeyPair()
	f.alicePub = crypto.PublicBytes(f.alicePriv)
	bobPriv, _ := crypto.GenerateKeyPair()
	bobPub := crypto.PublicBytes(bobPriv)
	if _, err := l.CreateAccount("alice", f.alicePub[:], 0); err != nil {
		t.Fatal(err)
	}
	bob, err := l.CreateAccount("bob", bobPub[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	f.bobID, f.bobRecipH = bob.ID, bob.RecipientHash
	if err := l.StoreToken("tok-a", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyDelta("alice", p2TopupMsat, ledger.KindTopup, "test-faucet"); err != nil {
		t.Fatal(err)
	}

	fakeLND := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/getinfo" {
			io.WriteString(w, `{"identity_pubkey":"`+hex.EncodeToString(f.alicePub[:])+`"}`)
			return
		}
		http.Error(w, `{"error":"down"}`, 500)
	}))
	t.Cleanup(fakeLND.Close)
	host := strings.TrimPrefix(fakeLND.URL, "https://")

	f.srv = New(cfg, l, lnclient.New(lnclient.Config{RESTHost: host}), postage.New(cfg, nil), rates.NewFeed("", 0))
	f.srv.keysendFn = f.fakeKeysend
	ts := httptest.NewServer(f.srv.routes())
	t.Cleanup(ts.Close)
	f.url = ts.URL
	return f
}

func (f *p2Fixture) fakeKeysend(ctx context.Context, dest string, amt int64, recs map[uint64][]byte) (string, int64, error) {
	if f.failKeysend.Load() {
		return "", 0, errors.New("keysend: no route (simulated peer down)")
	}
	env, err := envelope.Decode(recs[34349334])
	if err != nil {
		return "", 0, err
	}
	_, inserted, err := f.l.PutMessage(env.MsgID, f.bobID, recs[34349334], amt*1000)
	if err != nil {
		return "", 0, err
	}
	if inserted {
		f.delivered.Add(1)
	}
	f.lastAmt.Store(amt)
	return hex.EncodeToString(env.MsgID[:]), 0, nil
}

func (f *p2Fixture) signedEnv(t *testing.T, signup bool) ([]byte, string) {
	t.Helper()
	var msgID [32]byte
	rand.Read(msgID[:])
	env := &envelope.Envelope{
		RecipientHash:     f.bobRecipH,
		MsgID:             msgID,
		SenderPubkey:      f.alicePub,
		Timestamp:         time.Now().Unix(),
		PayloadCiphertext: make([]byte, 40),
		Signup:            signup,
	}
	sig, err := crypto.SignEnvelope(env, f.alicePriv)
	if err != nil {
		t.Fatal(err)
	}
	env.Signature = sig
	bin, err := env.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return bin, hex.EncodeToString(msgID[:])
}

func (f *p2Fixture) post(t *testing.T, path, tok string, body []byte) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", f.url+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (f *p2Fixture) postRelayJSON(t *testing.T, path, secret string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", f.url+path, bytes.NewReader(raw))
	req.Header.Set("X-Relay-Secret", secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	respRaw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	json.Unmarshal(respRaw, &out)
	return resp.StatusCode, out
}

func (f *p2Fixture) get(t *testing.T, path, tok string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", f.url+path, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func (f *p2Fixture) balance(t *testing.T) int64 {
	t.Helper()
	b, err := f.l.Balance("alice")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *p2Fixture) memory(t *testing.T) (int64, bool) {
	t.Helper()
	alice, err := f.l.GetAccount("alice")
	if err != nil {
		t.Fatal(err)
	}
	ms, ok, err := f.l.GetPeerPostage(alice.ID, f.bobRecipH)
	if err != nil {
		t.Fatal(err)
	}
	return ms, ok
}

// --- T1 (Kernfall mit Quote): der Empfänger-Preis gewinnt, nicht die eigene Config ---

func TestP2SendPaysReceiverQuote(t *testing.T) {
	f := p2Setup(t)
	f.setQuote(100, 100) // Empfänger will 100, eigene Config wäre 10
	before := f.balance(t)

	envBin, msgID := f.signedEnv(t, false)
	code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin)
	if code != 202 || body["status"] != "settled" {
		t.Fatalf("send: %d %v", code, body)
	}
	if f.lastAmt.Load() != 100 {
		t.Fatalf("keysend amount = %d, want 100 (empfänger-autoritativ)", f.lastAmt.Load())
	}
	if num(body, "required_sats") != 100 || num(body, "surcharge_sats") != 0 {
		t.Fatalf("response: %v", body)
	}
	receipt, _ := body["receipt"].(map[string]any)
	if num(receipt, "amount_sats") != 100 {
		t.Fatalf("receipt: %v", receipt)
	}
	if bal := f.balance(t); bal != before-100_000 {
		t.Fatalf("net debit = %d, want 100000 (Fee-Reserve refundiert)", before-bal)
	}
	if ms, ok := f.memory(t); !ok || ms != 100_000 {
		t.Fatalf("memory = %d/%v, want 100000/true", ms, ok)
	}
	_ = msgID
}

func TestP2SignupSurchargeAndTipShareOneField(t *testing.T) {
	f := p2Setup(t)

	// Signup: required 300 = 100 Basis + 200 Welcome-Vorschuss (E2: EIN Aufschlag)
	f.setQuote(300, 100)
	envBin, _ := f.signedEnv(t, true)
	code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin)
	if code != 202 || body["status"] != "settled" || num(body, "surcharge_sats") != 200 {
		t.Fatalf("signup send: %d %v", code, body)
	}
	if f.lastAmt.Load() != 300 {
		t.Fatalf("signup keysend = %d, want 300 (NICHT 100+300 doppelt, P1-I01)", f.lastAmt.Load())
	}
	if ms, ok := f.memory(t); !ok || ms != 100_000 {
		t.Fatalf("signup memory = %d/%v, want 100000 (1×-Basis, Vorschuss bleibt draußen)", ms, ok)
	}

	// Signup + kleiner Tip: Welcome-Vorschuss (200) gewinnt
	envBin, _ = f.signedEnv(t, true)
	if code, body := f.post(t, "/v1/send?to=bob@beta&tip_sats=100", "tok-a", envBin); code != 202 || num(body, "surcharge_sats") != 200 {
		t.Fatalf("signup+tip: %d %v", code, body)
	}
	if f.lastAmt.Load() != 300 {
		t.Fatalf("signup+tip keysend = %d, want 300", f.lastAmt.Load())
	}

	// Kein Signup + Tip 5000: surcharge = tip, memory bleibt Basis
	f.setQuote(100, 100)
	envBin, _ = f.signedEnv(t, false)
	if code, body := f.post(t, "/v1/send?to=bob@beta&tip_sats=5000", "tok-a", envBin); code != 202 || num(body, "surcharge_sats") != 5000 {
		t.Fatalf("tip send: %d %v", code, body)
	}
	if f.lastAmt.Load() != 5100 {
		t.Fatalf("tip keysend = %d, want 5100", f.lastAmt.Load())
	}
	if ms, _ := f.memory(t); ms != 100_000 {
		t.Fatalf("tip memory = %d, want 100000 (Tip darf nie ins Memory)", ms)
	}
}

// --- T2: Ratchet runter — Sender folgt der Empfänger-Quote nach unten ---

func TestP2RatchetDown(t *testing.T) {
	f := p2Setup(t)
	f.setQuote(100, 100)
	envBin, _ := f.signedEnv(t, false)
	if code, _ := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin); code != 202 {
		t.Fatalf("first send: %d", code)
	}
	if ms, _ := f.memory(t); ms != 100_000 {
		t.Fatalf("memory after first: %d", ms)
	}
	f.setQuote(20, 20) // Empfänger senkt den Preis
	envBin, _ = f.signedEnv(t, false)
	if code, _ := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin); code != 202 {
		t.Fatalf("second send: %d", code)
	}
	if f.lastAmt.Load() != 20 {
		t.Fatalf("ratchet down keysend = %d, want 20", f.lastAmt.Load())
	}
	if ms, _ := f.memory(t); ms != 20_000 {
		t.Fatalf("memory after ratchet down = %d, want 20000", ms)
	}

	// Quote down → Reservierung spiegelt lastPaid (konservativ, §3.4)
	f.peerMode.Store("timeout")
	envBin, msgID := f.signedEnv(t, false)
	if code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin); code != 202 || body["status"] != "pending" {
		t.Fatalf("timeout send: %d %v", code, body)
	}
	due, _ := f.l.SpoolDue(time.Now().Add(time.Hour).Unix(), 10)
	if len(due) != 1 || due[0].MsgID != msgID || due[0].Sats != 20 {
		t.Fatalf("reserve must mirror lastPaid (20), got %+v", due)
	}
}

// --- T5: Quote-Timeout → Spool → Recovery → Nachbuchung, kein Burn ---

func TestP2QuoteTimeoutSpoolsThenTopUpDelivers(t *testing.T) {
	f := p2Setup(t)
	f.peerMode.Store("timeout")
	before := f.balance(t)

	envBin, msgID := f.signedEnv(t, false)
	code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin)
	if code != 202 || body["status"] != "pending" {
		t.Fatalf("timeout must spool, not blind-send: %d %v", code, body)
	}
	if f.delivered.Load() != 0 {
		t.Fatal("no delivery attempt without a quote (kein Blind-Send)")
	}
	if bal := f.balance(t); bal != before-10_000-MaxRoutingFeeMsat(10) {
		t.Fatalf("reserve debit = %d, want 10030", before-bal)
	}
	due, err := f.l.SpoolDue(time.Now().Add(time.Hour).Unix(), 10)
	if err != nil || len(due) != 1 || due[0].Sats != 10 || due[0].SurchargeSats != 0 {
		t.Fatalf("due row: %+v err %v", due, err)
	}

	// Recovery: Empfänger wieder da, Preis 100 > reservierte 10 → Nachbuchung
	f.setQuote(100, 100)
	f.srv.TickSpool(time.Unix(due[0].CreatedAt+301, 0))
	if f.delivered.Load() != 1 || f.lastAmt.Load() != 100 {
		t.Fatalf("recovery delivery = %d/%d, want 1/100", f.delivered.Load(), f.lastAmt.Load())
	}
	if bal := f.balance(t); bal != before-100_000 {
		t.Fatalf("net debit after top-up = %d, want 100000 (kein Burn, kein Doppel)", before-bal)
	}
	hist, _ := f.l.History("alice", 50)
	deltas := 0
	for _, tx := range hist {
		if tx.Ref == "postage-delta:"+msgID && tx.DeltaMsat == -90_270 {
			deltas++ // 90 sats + Fee-Reserve-Differenz (300-30)
		}
	}
	if deltas != 1 {
		t.Fatalf("want exactly one postage-delta top-up of -90270, got %d", deltas)
	}
	if ms, ok := f.memory(t); !ok || ms != 100_000 {
		t.Fatalf("memory after ticker settle = %d/%v, want 100000/true (Memory-Write im Ticker!)", ms, ok)
	}
	if n, _ := f.l.SpoolPendingCount(); n != 0 {
		t.Fatalf("row must be gone after delivery: %d", n)
	}
	if _, raw := f.get(t, "/v1/outbox", "tok-a"); strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("outbox after delivery must be empty: %s", raw)
	}
}

// --- T13: Alt-Relay-Differenzierung — 404/Alt-Profil → Fallback, 5xx → Spool ---

func TestP2OldRelay404FallbackVsTimeoutSpool(t *testing.T) {
	f := p2Setup(t)

	// HTTP 404 (Alt-Relay) → Fallback eigene Config (foreign 10), sofort settled
	f.peerMode.Store("old404")
	envBin, _ := f.signedEnv(t, false)
	code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin)
	if code != 202 || body["status"] != "settled" {
		t.Fatalf("404 must fall back and settle: %d %v", code, body)
	}
	if f.lastAmt.Load() != 10 {
		t.Fatalf("404 fallback keysend = %d, want 10 (own config)", f.lastAmt.Load())
	}
	if n, _ := f.l.SpoolPendingCount(); n != 0 {
		t.Fatalf("404 must NOT spool: %d pending", n)
	}

	// 200 ohne required_sats (Alt-Relay) → Fallback auf foreign_sats der Antwort
	f.peerMode.Store("old200")
	envBin, _ = f.signedEnv(t, false)
	if code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin); code != 202 || body["status"] != "settled" {
		t.Fatalf("old200 must fall back and settle: %d %v", code, body)
	}
	if f.lastAmt.Load() != 7 {
		t.Fatalf("old200 fallback keysend = %d, want 7 (profile foreign_sats)", f.lastAmt.Load())
	}
	if ms, _ := f.memory(t); ms != 7_000 {
		t.Fatalf("old200 memory = %d, want 7000 (Fallback-Basis)", ms)
	}
	envBin, _ = f.signedEnv(t, true) // signup → welcome_sats der Antwort
	if code, _ := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin); code != 202 {
		t.Fatalf("old200 signup: %d", code)
	}
	if f.lastAmt.Load() != 21 {
		t.Fatalf("old200 signup keysend = %d, want 21", f.lastAmt.Load())
	}
	if ms, _ := f.memory(t); ms != 7_000 {
		t.Fatalf("old200 signup memory = %d, want 7000 (Welcome bleibt draußen)", ms)
	}

	// 5xx → SPOOLEN (kein Fallback, kein Blind-Send)
	f.peerMode.Store("500")
	before := f.balance(t)
	envBin, _ = f.signedEnv(t, false)
	if code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin); code != 202 || body["status"] != "pending" {
		t.Fatalf("500 must spool: %d %v", code, body)
	}
	if f.delivered.Load() != 3 { // nur die drei Fallback-Sends oben
		t.Fatalf("500 must not deliver: %d", f.delivered.Load())
	}
	if bal := f.balance(t); bal != before-10_030 {
		t.Fatalf("500 reserve = %d, want 10030", before-bal)
	}
}

// --- T16: Spool + Surcharge + Memory (Basis 10 + Tip 5000 → lastPaid 10) ---

func TestP2SpoolSurchargeSeparationAndMemory(t *testing.T) {
	f := p2Setup(t)
	f.peerMode.Store("timeout")
	before := f.balance(t)

	envBin, msgID := f.signedEnv(t, false)
	code, body := f.post(t, "/v1/send?to=bob@beta&tip_sats=5000", "tok-a", envBin)
	if code != 202 || body["status"] != "pending" {
		t.Fatalf("timeout+tip must spool: %d %v", code, body)
	}
	due, _ := f.l.SpoolDue(time.Now().Add(time.Hour).Unix(), 10)
	if len(due) != 1 || due[0].MsgID != msgID {
		t.Fatalf("due: %+v", due)
	}
	// P1-I01-Invariante: Sats - SurchargeSats == 1×-Basis
	if due[0].Sats != 5010 || due[0].SurchargeSats != 5000 || due[0].Sats-due[0].SurchargeSats != 10 {
		t.Fatalf("reserve split = %d/%d, want 5010/5000 (Basis 10)", due[0].Sats, due[0].SurchargeSats)
	}
	if bal := f.balance(t); bal != before-5010*1000-MaxRoutingFeeMsat(5010) {
		t.Fatalf("reserve debit = %d, want %d", before-bal, 5010*1000+MaxRoutingFeeMsat(5010))
	}

	// Recovery: Quote = reservierte Basis → ohne Nachbuchung zugestellt
	f.setQuote(10, 10)
	f.srv.TickSpool(time.Unix(due[0].CreatedAt+301, 0))
	if f.delivered.Load() != 1 || f.lastAmt.Load() != 5010 {
		t.Fatalf("delivery = %d/%d, want 1/5010", f.delivered.Load(), f.lastAmt.Load())
	}
	if ms, ok := f.memory(t); !ok || ms != 10_000 {
		t.Fatalf("memory = %d/%v, want 10000 — NICHT 5010 (T16: Tip bleibt draußen)", ms, ok)
	}
	if bal := f.balance(t); bal != before-5_010_000 {
		t.Fatalf("net debit = %d, want 5010000", before-bal)
	}
}

// --- T12: Dead-Letter-Refund exakt, kein Memory-Write ---

func TestP2DeadLetterRefundExactNoMemory(t *testing.T) {
	f := p2Setup(t)
	f.peerMode.Store("timeout")
	before := f.balance(t)

	envBin, msgID := f.signedEnv(t, false)
	if code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin); code != 202 || body["status"] != "pending" {
		t.Fatalf("spool: %d %v", code, body)
	}
	due, _ := f.l.SpoolDue(time.Now().Add(time.Hour).Unix(), 10)
	created := due[0].CreatedAt

	f.setQuote(10, 10) // Quote ok, aber keysend scheitert
	f.failKeysend.Store(true)
	f.srv.TickSpool(time.Unix(created+301, 0))
	if f.delivered.Load() != 0 {
		t.Fatal("must not deliver while keysend fails")
	}

	f.srv.TickSpool(time.Unix(created+spoolRetentionSec+1, 0))
	if bal := f.balance(t); bal != before {
		t.Fatalf("dead letter must refund EXACTLY reserve+fee: bal %d, before %d", bal, before)
	}
	hist, _ := f.l.History("alice", 50)
	refunds := 0
	for _, tx := range hist {
		if tx.Kind == ledger.KindFee && tx.Ref == "dead-refund:"+msgID {
			refunds++
		}
	}
	if refunds != 1 {
		t.Fatalf("want exactly one dead-refund, got %d", refunds)
	}
	if _, ok := f.memory(t); ok {
		t.Fatal("dead letter must NOT write reciprocity memory")
	}
	_, raw := f.get(t, "/v1/outbox", "tok-a")
	var list []ledger.OutboxEntry
	json.Unmarshal(raw, &list)
	if len(list) != 1 || list[0].MsgID != msgID || list[0].Status != "dead" {
		t.Fatalf("outbox: %s", raw)
	}
}

// --- Nachbuchung nicht deckbar → dead letter + voller Refund der Reservierung ---

func TestP2TopUpInsufficientDeadRefund(t *testing.T) {
	f := p2Setup(t)
	f.peerMode.Store("timeout")
	before := f.balance(t)

	envBin, _ := f.signedEnv(t, false)
	if code, _ := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin); code != 202 {
		t.Fatalf("spool: %d", code)
	}
	due, _ := f.l.SpoolDue(time.Now().Add(time.Hour).Unix(), 10)

	// Balance fast leerfahren: Nachbuchung (90270) passt nicht mehr
	bal := f.balance(t)
	if err := f.l.ApplyDelta("alice", -(bal - 50_000), ledger.KindWithdraw, "drain"); err != nil {
		t.Fatal(err)
	}
	f.setQuote(100, 100)
	f.srv.TickSpool(time.Unix(due[0].CreatedAt+301, 0))
	if f.delivered.Load() != 0 {
		t.Fatal("insufficient top-up must NOT deliver")
	}
	if got := f.balance(t); got != 50_000+10_030 {
		t.Fatalf("balance = %d, want 60030 (Reserve+Fee voll zurück)", got)
	}
	_, raw := f.get(t, "/v1/outbox", "tok-a")
	var list []ledger.OutboxEntry
	json.Unmarshal(raw, &list)
	if len(list) != 1 || list[0].Status != "dead" {
		t.Fatalf("outbox: %s", raw)
	}
	_ = before
}

// --- §3.2: Empfänger verwirft → Outbox-Status rejected-underpaid ---

func TestP2RelayRejectMarksOutbox(t *testing.T) {
	f := p2Setup(t)
	f.setQuote(10, 10)
	envBin, msgID := f.signedEnv(t, false)
	code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin)
	if code != 202 || body["status"] != "settled" {
		t.Fatalf("send: %d %v", code, body)
	}

	// ohne Secret → 401
	if c, _ := f.postRelayJSON(t, "/v1/relay/reject", "wrong", map[string]any{"msg_id": msgID}); c != 401 {
		t.Fatalf("wrong secret: %d", c)
	}
	// fremde/ungekannte msg_id → marked=false
	unknown := strings.Repeat("ab", 32)
	if c, b := f.postRelayJSON(t, "/v1/relay/reject", "test-secret", map[string]any{"msg_id": unknown}); c != 200 || b["marked"] != false {
		t.Fatalf("unknown msg: %d %v", c, b)
	}
	// Peer-Meldung des Empfängers → Outbox-Eintrag für den synchronen Send
	if c, b := f.postRelayJSON(t, "/v1/relay/reject", "test-secret", map[string]any{"msg_id": msgID, "paid_sats": 5, "required_sats": 10}); c != 200 || b["marked"] != true {
		t.Fatalf("reject: %d %v", c, b)
	}
	_, raw := f.get(t, "/v1/outbox", "tok-a")
	var list []ledger.OutboxEntry
	json.Unmarshal(raw, &list)
	if len(list) != 1 || list[0].MsgID != msgID || list[0].Status != "rejected-underpaid" {
		t.Fatalf("outbox must show rejected-underpaid: %s", raw)
	}

	// Spool-Variante: pending-Reihe wird umgedreht und nie wieder zugestellt
	f.peerMode.Store("timeout")
	envBin, msgID2 := f.signedEnv(t, false)
	if code, body := f.post(t, "/v1/send?to=bob@beta", "tok-a", envBin); code != 202 || body["status"] != "pending" {
		t.Fatalf("spool send: %d %v", code, body)
	}
	f.setQuote(10, 10)
	if c, b := f.postRelayJSON(t, "/v1/relay/reject", "test-secret", map[string]any{"msg_id": msgID2}); c != 200 || b["marked"] != true {
		t.Fatalf("reject pending: %d %v", c, b)
	}
	due, _ := f.l.SpoolDue(time.Now().Add(time.Hour).Unix(), 10)
	for _, p := range due {
		if p.MsgID == msgID2 {
			t.Fatal("rejected row must not be due for retry")
		}
	}
	deliveredBefore := f.delivered.Load()
	f.srv.TickSpool(time.Now().Add(time.Hour))
	if f.delivered.Load() != deliveredBefore {
		t.Fatal("ticker must not deliver a rejected row")
	}
}

// --- 402 enthält required_sats (maschinenlesbar für Retry nach Topup) ---

func TestP2Insufficient402CarriesRequiredSats(t *testing.T) {
	f := p2Setup(t)
	f.setQuote(100, 100)
	bal := f.balance(t)
	if err := f.l.ApplyDelta("alice", -(bal - 50_000), ledger.KindWithdraw, "drain"); err != nil {
		t.Fatal(err)
	}
	envBin, _ := f.signedEnv(t, false)
	req, _ := http.NewRequest("POST", f.url+"/v1/send?to=bob@beta", bytes.NewReader(envBin))
	req.Header.Set("Authorization", "Bearer tok-a")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var body map[string]any
	json.Unmarshal(raw, &body)
	if resp.StatusCode != 402 || num(body, "required_sats") != 100 {
		t.Fatalf("want 402 + required_sats=100, got %d %s", resp.StatusCode, raw)
	}
	if f.delivered.Load() != 0 {
		t.Fatal("402 must not deliver")
	}
}

// --- P1-I01-Invariante direkt: totalOf() ---

func TestP2TotalOfInvariant(t *testing.T) {
	q := peerQuote{Required: 300, RequiredBase: 100}
	base, sur, total := totalOf(q, 0)
	if base != 100 || sur != 200 || total != 300 || total-sur != base {
		t.Fatalf("signup: %d/%d/%d", base, sur, total)
	}
	base, sur, total = totalOf(q, 5000) // Tip > Welcome-Delta
	if base != 100 || sur != 5000 || total != 5100 || total-sur != base {
		t.Fatalf("signup+tip: %d/%d/%d", base, sur, total)
	}
	q = peerQuote{Required: 100, RequiredBase: 100}
	base, sur, total = totalOf(q, 42)
	if base != 100 || sur != 42 || total != 142 || total-sur != base {
		t.Fatalf("plain+tip: %d/%d/%d", base, sur, total)
	}
	// P1-Peer ohne required_base_sats (Guard: total ≥ required)
	q = peerQuote{Required: 300, RequiredBase: 300} // approximierte Basis = required
	base, sur, total = totalOf(q, 0)
	if total != 300 || total-sur != base {
		t.Fatalf("p1-peer: %d/%d/%d", base, sur, total)
	}
}
