// Package relaysrv: HTTP relay API server (spec §7).
// Endpoints: /v1/auth, /v1/balance, /v1/send, /v1/inbox, /v1/profile/{addr},
// /v1/blob, /v1/blob/{sha256}.
// Etappe 4a: persistent auth tokens (SQLite), blob ACL, storage quota.
package relaysrv

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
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

type Server struct {
	cfg     *config.Config
	ledger  *ledger.Ledger
	ln      *lnclient.Client
	postage *postage.Service

	// Etappe B: directory — rate feed (§25/§26) + 429 budget for anonymous reads.
	rateFeed *rates.Feed
	pubLim   *pubLimit

	// IdP (§21/§29): OIDC sessions/codes/tokens + ES256 key.
	oidc *oidcState

	// Etappe 6: ephemeral WebAuthn ceremony sessions (shortcut:
	// in-memory, single process; externalize for multi-instance relays).
	waMu       sync.Mutex
	waSessions map[string]waSessionEntry

	// Etappe R test seam: nil = s.ln.SendKeysend (lnclient shells out to lncli).
	keysendFn func(ctx context.Context, dest string, amt int64, recs map[uint64][]byte) (string, int64, error)

	// transport signing key (TLV 34349337) + DNS discovery cache (§4.2)
	tkeyMu sync.Mutex
	tkey   *btcec.PrivateKey
	dnsMu  sync.Mutex
	dns    map[string]dnsEntry

	// Etappe A: LAN-only operator panel state (nonce, tokens, verify seam).
	adm *adminState
}

// New: the feed is built and started by the caller (relayd shares it with
// the LN ingest — tax stamp §25 applies to ALL inflows, not just cards).
func New(cfg *config.Config, l *ledger.Ledger, ln *lnclient.Client, p *postage.Service, feed *rates.Feed) *Server {
	return &Server{cfg: cfg, ledger: l, ln: ln, postage: p, waSessions: map[string]waSessionEntry{},
		rateFeed: feed,
		pubLim:   newPubLimit(cfg.Rates.PublicRPM),
		oidc:     newOIDCState(cfg.DataDir),
		adm:      &adminState{tokens: map[string]time.Time{}, fails: map[string][]time.Time{}},
		dns:      map[string]dnsEntry{}}
}

// relayTransportKey: transport signing key (spec §2, TLV 34349337) —
// loaded on first send or automatically generated and persisted.
func (s *Server) relayTransportKey() (*btcec.PrivateKey, error) {
	s.tkeyMu.Lock()
	defer s.tkeyMu.Unlock()
	if s.tkey != nil {
		return s.tkey, nil
	}
	path := s.cfg.DataDir + "/relay_transport.key"
	if data, err := os.ReadFile(path); err == nil {
		priv, err := crypto.LoadPrivatePEM(data)
		if err != nil {
			return nil, err
		}
		s.tkey = priv
		return priv, nil
	}
	priv, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	pemBytes, err := crypto.PrivatePEM(priv)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pemBytes, 0600); err != nil {
		return nil, err
	}
	s.tkey = priv
	return priv, nil
}

// routes assembles the complete HTTP API (+ optional web UI from ui_dir) —
// split out for in-process tests via httptest.
func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth", s.handleAuth)
	mux.HandleFunc("/v1/balance", s.auth(s.handleBalance))
	mux.HandleFunc("/v1/send", s.auth(s.handleSend))
	mux.HandleFunc("/v1/inbox", s.auth(s.handleInbox))
	mux.HandleFunc("/v1/inbox/", s.auth(s.handleInboxDelete))
	// P3 (§3.6): per-account postage override (GET/POST, E4 cap 100 EUR)
	mux.HandleFunc("/v1/settings/postage", s.auth(s.handleSettingsPostage))
	mux.HandleFunc("/v1/profile/", s.handleProfile) // key + postage lookup
	mux.HandleFunc("/v1/blob", s.auth(s.handleBlobUpload))
	mux.HandleFunc("/v1/blob/", s.auth(s.handleBlobGet))
	// §30.2: read-only byte-postage quote (client asks before uploading)
	mux.HandleFunc("/v1/porto/quote", s.auth(s.handlePortoQuote))
	// Etappe J1: Drive — usage info + tier purchase (release = DELETE /v1/blob)
	mux.HandleFunc("/v1/drive/usage", s.auth(s.handleDriveUsage))
	mux.HandleFunc("/v1/drive/buy", s.auth(s.handleDriveBuy))
	mux.HandleFunc("/v1/state", s.auth(s.handleState))
	mux.HandleFunc("/v1/relay/blob/", s.relayBlob)
	mux.HandleFunc("/v1/receipts", s.auth(s.handleReceipts))
	// Etappe R: Versand-Spool — Outbox-Status eigener pending/dead Sends
	mux.HandleFunc("/v1/outbox", s.auth(s.handleOutbox))
	mux.HandleFunc("/v1/relay/receipt", s.relayReceipt)
	// P2 (Porto-Reziprozität §3.2): peer meldet verworfene Unterzahlung
	mux.HandleFunc("/v1/relay/reject", s.relayReject)
	// Etappe G2 (§25): hash-chained statements — account + operator
	mux.HandleFunc("/v1/statement", s.auth(s.handleStatement))
	mux.HandleFunc("/v1/relay/statement", s.handleOperatorStatement)
	mux.HandleFunc("/v1/account", s.handleAccount)
	// Wallet: Lightning top-up/withdrawal + LUD-16 (see wallet.go)
	mux.HandleFunc("/v1/topup", s.auth(s.handleTopup))
	mux.HandleFunc("/v1/withdraw", s.auth(s.handleWithdraw))
	mux.HandleFunc("/.well-known/lnurlp/", s.handleLNURLP)
	// Etappe 6: WebAuthn/Passkey (CONCEPT §21)
	mux.HandleFunc("/v1/webauthn/register/begin", s.auth(s.handleWARegisterBegin))
	mux.HandleFunc("/v1/webauthn/register/finish", s.auth(s.handleWARegisterFinish))
	mux.HandleFunc("/v1/webauthn/login/begin", s.handleWALoginBegin)
	mux.HandleFunc("/v1/webauthn/login/finish", s.handleWALoginFinish)
	mux.HandleFunc("/v1/webauthn/credentials", s.auth(s.handleWAList))
	mux.HandleFunc("/v1/webauthn/credentials/delete", s.auth(s.handleWADelete))
	mux.HandleFunc("/v1/webauthn/wrap-upgrade", s.auth(s.handleWAWrapUpgrade))
	// IdP (§21/§29): OIDC — Discovery, JWKS, Auth/Token/Userinfo, Demo-RP
	mux.HandleFunc("/.well-known/openid-configuration", s.handleOIDCDiscovery)
	mux.HandleFunc("/oidc/", s.handleOIDCRouter)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		// currencies: §26 — Etappe B populates only btc; from Etappe K from the config.
		// byte_porto + rate: the UI uses these for the byte-postage estimate in compose.
		// byte_porto_staffel: §30.2 marginal tiers (prices are fixed constants, the
		// flat field above is only the on/off gate) so clients estimate exactly.
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"ok": true, "currencies": []string{"btc"},
			"byte_porto_meur_per_mb": s.cfg.Postage.BytePortoMEurPerMB,
			"byte_porto_staffel":     staffelSchedule(),
			"foreign_meur":           s.cfg.Postage.ForeignMEur,
			"network":                s.cfg.LND.Network,
			"drive": map[string]any{"enabled": s.cfg.Drive.Enabled,
				"quota_mb": s.cfg.Drive.QuotaMB}}
		if rate, ok := s.rateFeed.Current(); ok {
			resp["rate_meur_per_btc"] = rate.MEurPerBtc
		}
		// Etappe R: Spool-Fuellstand fuer Monitoring
		if n, err := s.ledger.SpoolPendingCount(); err == nil {
			resp["spool"] = map[string]any{"pending": n}
		}
		json.NewEncoder(w).Encode(resp)
	})

	// Etappe O (self-hosting): web UI from ui_dir (see ui.go)
	s.registerUI(mux)

	return mux
}

func (s *Server) ListenAndServe() error {
	// Clean expired tokens on startup
	s.ledger.CleanExpiredTokens()
	mux := s.routes()

	// Etappe 6b: retry ticker for receipts whose peer mirror failed
	go func() {
		for range time.Tick(60 * time.Second) {
			items, err := s.ledger.PendingReceipts(200)
			if err != nil || len(items) == 0 {
				continue
			}
			s.mirrorReceipts(items)
		}
	}()

	// Etappe R: send-spool retry ticker — exakt das 6b-Muster (60s, dropped
	// ticks = singleflight); TickSpool ist exportiert fuer Unit-Tests.
	go func() {
		for range time.Tick(60 * time.Second) {
			s.TickSpool(time.Now())
		}
	}()

	log.Printf("relaysrv: listening on %s", s.cfg.ListenAddr)
	srv := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv.ListenAndServe()
}

// --- auth middleware (persistent tokens, Etappe 4a) ---

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == "" {
			http.Error(w, `{"error":"unauthorized"}`, 401)
			return
		}
		account, err := s.ledger.LookupToken(tok)
		if err != nil {
			http.Error(w, `{"error":"internal"}`, 500)
			return
		}
		if account == "" {
			http.Error(w, `{"error":"unauthorized"}`, 401)
			return
		}
		r.Header.Set("X-Bmail-Account", account)
		next(w, r)
	}
}

// --- POST /v1/auth ---
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	var req struct {
		Address string `json:"address"`
		Pubkey  string `json:"pubkey_hex"`
		Sig     string `json:"sig"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, `{"error":"bad request"}`, 400)
		return
	}
	pubBytes, err := hex.DecodeString(req.Pubkey)
	if err != nil || len(pubBytes) != 33 {
		http.Error(w, `{"error":"invalid pubkey"}`, 400)
		return
	}
	pub, err := crypto.ParsePubKey(pubBytes)
	if err != nil {
		http.Error(w, `{"error":"invalid pubkey"}`, 400)
		return
	}
	sigBytes, err := hex.DecodeString(req.Sig)
	if err != nil || len(sigBytes) != 64 {
		http.Error(w, `{"error":"invalid signature"}`, 400)
		return
	}
	challengeTarget := req.Address
	if challengeTarget == "" {
		challengeTarget = req.Pubkey
	}
	challenge := []byte("bmail-auth-v1:" + challengeTarget)
	digest := crypto.AuthDigest(challenge)
	if err := crypto.Verify(pub, digest, sigBytes); err != nil {
		http.Error(w, `{"error":"signature verification failed"}`, 401)
		return
	}
	var acct *ledger.Account
	if req.Address == "" {
		acct, err = s.ledger.LookupByRecipientHash(sha256.Sum256(pubBytes))
	} else {
		acct, err = s.ledger.GetAccount(req.Address)
	}
	if err != nil {
		http.Error(w, `{"error":"account not found"}`, 404)
		return
	}
	if hex.EncodeToString(acct.MailboxPubkey) != req.Pubkey {
		http.Error(w, `{"error":"pubkey mismatch"}`, 401)
		return
	}
	tok := make([]byte, 32)
	rand.Read(tok)
	tokenStr := hex.EncodeToString(tok)

	// Persist token to SQLite (survives restart)
	if err := s.ledger.StoreToken(tokenStr, acct.Name); err != nil {
		http.Error(w, `{"error":"token store"}`, 500)
		return
	}

	json.NewEncoder(w).Encode(map[string]string{"token": tokenStr, "address": acct.Name})
}

// --- GET /v1/balance ---
func (s *Server) handleBalance(w http.ResponseWriter, r *http.Request) {
	if !curOK(w, r) { // §26: Etappe B knows only btc
		return
	}
	account := r.Header.Get("X-Bmail-Account")
	bal, err := s.ledger.Balance(account)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%v"}`, err), 500)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"balance_msat": bal, "currency": "btc"})
}

// effectivePostageSats resolves base and welcome postage in sats — delegates
// to internal/postage (P1 refactor F-03: one source for HTTP server + ingest;
// EUR-dynamic via foreign_meur when a rate is available, static sats fallback).
func (s *Server) effectivePostageSats() (int64, int64) {
	return postage.EffectiveSats(s.cfg, s.rateFeed)
}

// rememberPeerPostage: reciprocity memory (P1, E2) — the BASE postage of a
// just-SETTLED send (tip and welcome advance stay out), keyed on
// sha256(client pubkey) = recipient_hash, stable over relay moves.
// Never called on spool/dead-letter paths (their memory-write is P2).
func (s *Server) rememberPeerPostage(account string, peerHash [32]byte, baseSats int64) {
	acct, err := s.ledger.GetAccount(account)
	if err != nil {
		log.Printf("postage memory: lookup %s: %v", account, err)
		return
	}
	if err := s.ledger.SetPeerPostage(acct.ID, peerHash, baseSats*1000); err != nil {
		log.Printf("postage memory: write %s: %v", account, err)
	}
}

func shortHex(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// --- POST /v1/send ---
const maxTipSats = 5000 // §30.4: hard upper limit for the satoshi enclosure in the letter

func (s *Server) handleSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	account := r.Header.Get("X-Bmail-Account")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		http.Error(w, `{"error":"read body"}`, 400)
		return
	}
	env, err := envelope.Decode(raw)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%v"}`, err), 400)
		return
	}
	if err := crypto.VerifyEnvelope(env, env.SenderPubkey[:], env.Signature); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"bad envelope sig: %v"}`, err), 400)
		return
	}

	msgIDHex := hex.EncodeToString(env.MsgID[:])
	dup, err := s.ledger.MsgWasSent(msgIDHex)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"ledger: %v"}`, err), 500)
		return
	}
	if dup {
		http.Error(w, `{"error":"duplicate msg_id"}`, 409)
		return
	}

	foreignSats, welcomeSats := s.effectivePostageSats()

	// §30.4 satoshi enclosure: pay the postage suggestion in the same keysend
	// (return postage/tip). Hard cap so the letter doesn't become a payment rail.
	// (E2: the cap applies to the voluntary tip only — the signup welcome
	// advance is receiver-quoted service-registration postage, not a tip.)
	tipAmt := int64(0)
	if tsv := strings.TrimSpace(r.URL.Query().Get("tip_sats")); tsv != "" {
		n, err := strconv.ParseInt(tsv, 10, 64)
		if err != nil || n < 0 || n > maxTipSats {
			http.Error(w, fmt.Sprintf(`{"error":"tip_sats must be 0..%d"}`, maxTipSats), 400)
			return
		}
		tipAmt = n
	}

	envBin, _ := env.MarshalBinary()

	targetHint := strings.TrimSpace(r.URL.Query().Get("to"))
	targetRelay := ""
	if i := strings.Index(targetHint, "@"); i >= 0 {
		targetRelay = targetHint[i+1:]
	}

	// Local direct delivery when (a) no peers are configured at all (single-relay
	// operation) or (b) ?to=name@<own-relay-name> explicitly addresses this relay.
	// Evaluated BEFORE checking len(s.cfg.Peers) == 0 so single-relay setups work.
	// P3 (§3.5): receiver-authoritative pricing + reciprocity memory on the local
	// path too, using the exact same RequiredSats + surcharge formula as peer send.
	localAcct, localErr := s.ledger.LookupByRecipientHash(env.RecipientHash)
	if localErr == nil && (len(s.cfg.Peers) == 0 || s.isOwnDomain(targetRelay)) {
		senderHash := sha256.Sum256(env.SenderPubkey[:])
		var lastPaidMsat int64
		if ms, ok, err := s.ledger.GetPeerPostage(localAcct.ID, senderHash); err == nil && ok {
			lastPaidMsat = ms
		}
		reqSats, _ := postage.RequiredSats(s.cfg, s.rateFeed, localAcct.PostageMEur, lastPaidMsat, env.Signup)
		reqBaseSats, _ := postage.RequiredSats(s.cfg, s.rateFeed, localAcct.PostageMEur, lastPaidMsat, false)
		q := peerQuote{Required: reqSats, RequiredBase: reqBaseSats}
		baseSats, surchargeSats, totalSats := totalOf(q, tipAmt)
		sendMsat := totalSats * 1000
		ins, err := s.ledger.DeliverLocal(account, localAcct.ID, localAcct.Name, env.MsgID, envBin, sendMsat, msgIDHex, s.ratePtr())
		if err != nil {
			if errors.Is(err, ledger.ErrInsufficient) {
				sendInsufficient402(w, err, totalSats)
				return
			}
			http.Error(w, fmt.Sprintf(`{"error":"local deliver: %v"}`, err), 500)
			return
		}
		if ins {
			s.rememberPeerPostage(account, env.RecipientHash, baseSats) // E2: 1× basis without surcharge
		}
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{
			"msg_id": msgIDHex,
			"receipt": map[string]any{
				"amount_sats":  q.Required,
				"preimage_b64": base64.StdEncoding.EncodeToString(env.MsgID[:]),
			},
			"required_sats":  q.Required,
			"surcharge_sats": surchargeSats,
			"tip_sats":       tipAmt,
		})
		log.Printf("send: %s -> local %s, %d sats (base=%d, sur=%d, tip=%d)", account, localAcct.Name, totalSats, baseSats, surchargeSats, tipAmt)
		return
	}

	// Peer delivery: reserve postage + tip + max 0.3% routing fee from sender;
	// unused routing fee is refunded immediately after keysend settles.
	var destNode string
	var destName string
	var destURL string    // target relay HTTP base (P2 quote-before-send)
	var destSecret string // X-Relay-Secret for configured peers (429 bypass, F-06)
	if targetRelay != "" {
		if relayURL, nodePub, err := s.resolveDomainRelay(r.Context(), targetRelay); err == nil {
			destNode, destName, destURL = nodePub, targetRelay, relayURL
			if p := s.lookupPeer(targetRelay); p != nil {
				destSecret = p.Token
			}
		} else {
			// Never silently fall back to Peers[0] on an explicit unknown domain
			// (catches typos like lighningmail.app immediately instead of spooling).
			http.Error(w, fmt.Sprintf(`{"error":"unknown recipient domain: %s"}`, targetRelay), 404)
			return
		}
	}
	if destNode == "" {
		if len(s.cfg.Peers) == 0 {
			http.Error(w, `{"error":"no peers configured"}`, 500)
			return
		}
		peer := &s.cfg.Peers[0]
		destNode, destName, destURL, destSecret = peer.NodePubkey, peer.Name, peer.URL, peer.Token
	}

	if s.ln == nil && s.keysendFn == nil {
		http.Error(w, `{"error":"lnd unavailable"}`, 503)
		return
	}
	if s.ln != nil {
		if _, err := s.ln.GetInfo(r.Context()); err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"lnd: %v"}`, err), 500)
			return
		}
	}

	// P2 (§3.4): RECEIVER-AUTHORITATIVE quote before send — the target relay's
	// required_sats is the price (FX-Hoheit beim Empfänger), not our own config.
	var q peerQuote
	var qErr error
	if addr := addrLocalPart(targetHint); addr != "" {
		q, qErr = s.fetchPeerQuote(r.Context(), destURL, destSecret, addr, hex.EncodeToString(env.SenderPubkey[:]), env.Signup)
	} else {
		// no ?to= routing hint (Peers[0] fallback): nothing to quote → own
		// config price, exactly like before P2 (Alt-Relay semantics).
		q = peerQuote{Required: foreignSats, RequiredBase: foreignSats, Fallback: true}
		if env.Signup {
			q.Required = welcomeSats
		}
	}
	if qErr != nil {
		// E3: quote down (timeout/5xx/network) → SPOOL with a conservative
		// reserve, never blind-send. Reserve base = max(own default, own
		// reciprocity mirror for this recipient); TickSpool re-quotes and
		// top-up-charges the difference (§3.4 step 4, F-02).
		rq := peerQuote{Required: foreignSats, RequiredBase: foreignSats, Fallback: true}
		if env.Signup {
			rq.Required = welcomeSats
		}
		if acct, aerr := s.ledger.GetAccount(account); aerr == nil {
			if ms, ok, _ := s.ledger.GetPeerPostage(acct.ID, env.RecipientHash); ok {
				if mirror := (ms + 999) / 1000; mirror > rq.RequiredBase {
					rq.Required += mirror - rq.RequiredBase
					rq.RequiredBase = mirror
				}
			}
		}
		_, reserveSur, reserveSats := totalOf(rq, tipAmt)
		reserveDebitMsat := reserveSats*1000 + MaxRoutingFeeMsat(reserveSats)
		if err := s.ledger.ApplyDeltaMeta(account, -reserveDebitMsat, ledger.KindPostageOut, msgIDHex, "btc", s.ratePtr()); err != nil {
			sendInsufficient402(w, err, reserveSats)
			return
		}
		now := time.Now().Unix()
		if sErr := s.enqueueSpool(account, targetHint, destNode, env, envBin, reserveSats, reserveSur, now); sErr != nil {
			s.ledger.ApplyDeltaMeta(account, reserveDebitMsat, ledger.KindPostageOut, "refund:"+msgIDHex, "btc", s.ratePtr())
			http.Error(w, fmt.Sprintf(`{"error":"quote: %v (spool: %v)"}`, qErr, sErr), 502)
			return
		}
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{
			"msg_id": msgIDHex,
			"status": "pending",
		})
		log.Printf("send: %s -> peer %s quote down (%v) — %d sats reserviert, gespoolt: %s", account, destName, qErr, reserveSats, shortHex(msgIDHex, 16))
		return
	}

	// P1-I01 guard: base/surcharge/total from ONE quote — total-surcharge is
	// exactly the 1× basis (the reciprocity memory value), the signup advance
	// and the voluntary tip share the surcharge field (E2).
	baseSats, surchargeSats, totalSats := totalOf(q, tipAmt)
	feeReserveMsat := MaxRoutingFeeMsat(totalSats)
	totalDebitMsat := totalSats*1000 + feeReserveMsat
	if err := s.ledger.ApplyDeltaMeta(account, -totalDebitMsat, ledger.KindPostageOut, msgIDHex, "btc", s.ratePtr()); err != nil {
		sendInsufficient402(w, err, totalSats)
		return
	}

	now := time.Now().Unix()

	// Etappe R: delivery runs deliver() — same path the spool ticker retries on.
	preimage, feeMsat, err := s.deliver(r.Context(), envBin, destNode, totalSats)
	if err != nil {
		if sErr := s.enqueueSpool(account, targetHint, destNode, env, envBin, totalSats, surchargeSats, now); sErr != nil {
			s.ledger.ApplyDeltaMeta(account, totalDebitMsat, ledger.KindPostageOut, "refund:"+msgIDHex, "btc", s.ratePtr())
			http.Error(w, fmt.Sprintf(`{"error":"keysend: %v (spool: %v)"}`, err, sErr), 502)
			return
		}
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{
			"msg_id": msgIDHex,
			"status": "pending",
		})
		log.Printf("send: %s -> peer %s down (%v) — gespoolt: %s", account, destName, err, shortHex(msgIDHex, 16))
		return
	}

	if unused := feeReserveMsat - feeMsat; unused > 0 {
		_ = s.ledger.ApplyDeltaMeta(account, unused, ledger.KindPostageOut, "refund:fee:"+msgIDHex, "btc", s.ratePtr())
	}
	// Settled peer send: write the reciprocity memory — the receiver-quoted
	// 1× BASIS only (E2: welcome advance and tip stay out).
	s.rememberPeerPostage(account, env.RecipientHash, baseSats)

	resp := map[string]any{
		"msg_id": msgIDHex,
		"status": "settled",
		"receipt": map[string]any{
			"amount_sats":  q.Required,
			"preimage_b64": base64.StdEncoding.EncodeToString([]byte(preimage)),
		},
		"required_sats":    q.Required,
		"surcharge_sats":   surchargeSats,
		"tip_sats":         tipAmt,
		"routing_fee_msat": feeMsat,
	}
	w.WriteHeader(202)
	json.NewEncoder(w).Encode(resp)
	log.Printf("send: %s -> peer %s, %d sats (Quote required=%d basis=%d fallback=%v, +%d surcharge, %d msat fee), preimage=%s",
		account, destName, totalSats, q.Required, baseSats, q.Fallback, surchargeSats, feeMsat, shortHex(preimage, 16))
}

// sendInsufficient402: 402 with the machine-readable required_sats so clients
// can top up and retry the exact amount (P2, plan §3.4 step 5).
func sendInsufficient402(w http.ResponseWriter, err error, requiredSats int64) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(402)
	json.NewEncoder(w).Encode(map[string]any{
		"error":         fmt.Sprintf("insufficient balance: %v", err),
		"required_sats": requiredSats,
	})
}

// --- GET /v1/inbox ---
func (s *Server) handleInbox(w http.ResponseWriter, r *http.Request) {
	account := r.Header.Get("X-Bmail-Account")
	acct, err := s.ledger.GetAccount(account)
	if err != nil {
		http.Error(w, `{"error":"account not found"}`, 404)
		return
	}
	afterSeq := int64(0)
	if a := r.URL.Query().Get("after"); a != "" {
		fmt.Sscanf(a, "%d", &afterSeq)
	}
	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		fmt.Sscanf(l, "%d", &limit)
	}
	msgs, err := s.ledger.ListMessages(acct.ID, afterSeq, limit)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%v"}`, err), 500)
		return
	}
	// Etappe 6b: client fetch = ✓✓ (receipt stamp, async mirror to peers)
	s.stampInboxFetch(acct.ID, msgs)
	type inboxMsg struct {
		Seq          int64  `json:"seq"`
		MsgID        string `json:"msg_id_b64"`
		ReceivedAt   int64  `json:"received_at"`
		ReceivedSats int64  `json:"received_sats"` // §30.4: actually received via keysend (postage+enclosure), tamper-proof
		EnvelopeB64  string `json:"envelope_b64"`
	}
	out := make([]inboxMsg, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, inboxMsg{
			Seq:          m.Seq,
			MsgID:        base64.StdEncoding.EncodeToString(m.MsgID[:]),
			ReceivedAt:   m.CreatedAt,
			ReceivedSats: m.ReceivedMsat / 1000,
			EnvelopeB64:  base64.StdEncoding.EncodeToString(m.Envelope),
		})
	}
	nextSeq := int64(0)
	if len(msgs) > 0 {
		nextSeq = msgs[len(msgs)-1].Seq
	}
	json.NewEncoder(w).Encode(map[string]any{
		"messages": out,
		"next_seq": nextSeq,
	})
}

// handleInboxDelete — DELETE /v1/inbox/{msg_id_hex}: permanently removes a
// single message from the authenticated account's mailbox and unlinks any
// mail-only blobs whose global refcount dropped to zero.
func (s *Server) handleInboxDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != "DELETE" {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	account := r.Header.Get("X-Bmail-Account")
	msgHex := strings.TrimPrefix(r.URL.Path, "/v1/inbox/")
	msgBytes, err := hex.DecodeString(msgHex)
	if err != nil || len(msgBytes) != 32 {
		http.Error(w, `{"error":"invalid msg_id hex"}`, 400)
		return
	}
	var msgID [32]byte
	copy(msgID[:], msgBytes)

	acct, err := s.ledger.GetAccount(account)
	if err != nil {
		http.Error(w, `{"error":"account not found"}`, 404)
		return
	}
	deleted, orphans, err := s.ledger.DeleteMessage(acct.ID, msgID)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"delete: %v"}`, err), 500)
		return
	}
	if !deleted {
		http.Error(w, `{"error":"message not found"}`, 404)
		return
	}
	removed := 0
	for _, sha := range orphans {
		hexSha := hex.EncodeToString(sha[:])
		path := s.cfg.DataDir + "/blob/" + hexSha[:2] + "/" + hexSha
		if err := os.Remove(path); err == nil {
			removed++
		} else if !os.IsNotExist(err) {
			log.Printf("inbox delete: remove blob %s: %v", hexSha[:12], err)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"deleted":       true,
		"blobs_removed": removed,
	})
}

// --- POST /v1/account (bootstrap/registration) ---
// Etappe 6c: validate names strictly — account names end up in URLs, addresses and UI.
var acctNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

// Reserved names: belong to the SMTP/service world on the operator domain
// (legal notice, email routing) — else e.g. admin@ collides across two mailboxes.
// Unifying both worlds only comes with the bridge/smtp fallback (CONCEPT §4.2/§14).
var reservedNames = map[string]bool{
	"admin": true, "postmaster": true, "hostmaster": true, "webmaster": true,
	"abuse": true, "root": true, "info": true, "support": true, "hello": true,
	"contact": true, "impressum": true, "datenschutz": true, "privacy": true,
	"security": true, "mail": true, "mailer-daemon": true, "noreply": true, "no-reply": true,
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	var req struct {
		Name   string `json:"name"`
		Pubkey string `json:"pubkey"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, `{"error":"bad request"}`, 400)
		return
	}
	if !acctNameRe.MatchString(req.Name) {
		http.Error(w, `{"error":"invalid name (2-32 Zeichen: a-z 0-9 . _ -)"}`, 400)
		return
	}
	if reservedNames[req.Name] {
		http.Error(w, `{"error":"name reserviert (Service-/Impressumsadresse)"}`, 409)
		return
	}
	pubBytes, err := hex.DecodeString(req.Pubkey)
	if err != nil || len(pubBytes) != 33 {
		http.Error(w, `{"error":"invalid pubkey"}`, 400)
		return
	}
	acct, err := s.ledger.CreateAccount(req.Name, pubBytes, s.cfg.Drive.QuotaMB*1048576)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%v"}`, err), 409)
		return
	}
	// Regtest phase: every newly created account receives 10,000 test sats (10,000,000 msat).
	if s.cfg.LND.Network == "" || s.cfg.LND.Network == "regtest" {
		_ = s.ledger.ApplyDeltaMeta(acct.Name, 10_000_000, ledger.KindTopup, "regtest-faucet", "btc", s.ratePtr())
	}
	json.NewEncoder(w).Encode(map[string]any{
		"name":           acct.Name,
		"pubkey":         hex.EncodeToString(acct.MailboxPubkey),
		"recipient_hash": hex.EncodeToString(acct.RecipientHash[:]),
	})
}

// --- GET /v1/profile/{addr}: see directory.go (Etappe B) ---

// --- POST /v1/blob (attachment upload, spec §6.3, Etappe 4a: quota + ACL) ---
// Etappe J1: ?kind=drive marks personal drive files (spared by the
// retention sweep); DELETE on the same route = drive release.
func (s *Server) handleBlobUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method == "DELETE" {
		s.handleDriveRelease(w, r)
		return
	}
	if r.Method != "POST" {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		kind = "mail"
	}
	if kind != "mail" && kind != "drive" {
		http.Error(w, `{"error":"kind must be mail or drive"}`, 400)
		return
	}
	if kind == "drive" && !s.cfg.Drive.Enabled {
		http.Error(w, `{"error":"drive disabled"}`, 404)
		return
	}
	account := r.Header.Get("X-Bmail-Account")
	if r.ContentLength > s.cfg.Postage.BlobMaxBytes {
		http.Error(w, `{"error":"blob too large"}`, 413)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.Postage.BlobMaxBytes+1))
	if err != nil {
		http.Error(w, `{"error":"read body"}`, 500)
		return
	}
	if int64(len(raw)) > s.cfg.Postage.BlobMaxBytes {
		http.Error(w, `{"error":"blob too large"}`, 413)
		return
	}

	// Quota check
	if err := s.ledger.CheckQuota(account, int64(len(raw))); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"quota exceeded: %v"}`, err), 413)
		return
	}

	h := sha256.Sum256(raw)
	hexSha := hex.EncodeToString(h[:])
	dir := s.cfg.DataDir + "/blob/" + hexSha[:2]

	acct, err := s.ledger.GetAccount(account)
	if err != nil {
		http.Error(w, `{"error":"account lookup"}`, 500)
		return
	}

	// Etappe 7: byte postage — charge first, then store; failure refunds.
	// Only once per (account, blob): HasBlobAccess = already paid.
	// §30.2: config field is the on/off gate only; the price comes from the
	// fixed marginal tiers (BytePortoStaffelMsat). Free tier → no booking.
	var feeMsat int64
	if s.cfg.Postage.BytePortoMEurPerMB > 0 {
		exists, err := s.ledger.HasBlobAccess(acct.ID, h)
		if err != nil {
			http.Error(w, `{"error":"internal"}`, 500)
			return
		}
		if !exists {
			rate, ok := s.rateFeed.Current()
			if !ok {
				http.Error(w, `{"error":"no exchange rate — byte-porto unavailable"}`, 503)
				return
			}
			// §30.2: a chunked attachment's manifest is the ONE taxable unit —
			// its slices stay under the free tier, so tax the declared logical
			// total here, once, after verifying the declaration against disk
			// and ACL (a size lie would underpay → 400 before any booking).
			// Fail-closed: manifest-shaped blobs that fail strict parsing get 400.
			taxableSize := int64(len(raw))
			if man, err := ParseChunkManifest(raw); err == nil {
				if !s.verifyManifestChunks(acct.ID, man) {
					http.Error(w, `{"error":"manifest chunk verification failed"}`, 400)
					return
				}
				taxableSize = man.Size
			} else if !errors.Is(err, ErrNotManifest) {
				http.Error(w, `{"error":"invalid manifest"}`, 400)
				return
			}
			feeMsat = BytePortoStaffelMsat(taxableSize, rate.MEurPerBtc)
			if feeMsat > 0 {
				if err := s.ledger.ApplyDeltaMeta(account, -feeMsat, ledger.KindFee, "blob:"+hexSha, "btc", &rate); err != nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(402)
					json.NewEncoder(w).Encode(map[string]any{"error": "insufficient balance for byte-porto", "fee_msat": feeMsat})
					return
				}
			}
		}
	}

	// Only write file if new; always register blob ref
	if _, err := os.Stat(dir + "/" + hexSha); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0700); err != nil {
			s.refundBytePorto(account, feeMsat, hexSha)
			http.Error(w, fmt.Sprintf(`{"error":"write: %v"}`, err), 500)
			return
		}
		if err := os.WriteFile(dir+"/"+hexSha, raw, 0600); err != nil {
			s.refundBytePorto(account, feeMsat, hexSha)
			http.Error(w, fmt.Sprintf(`{"error":"write: %v"}`, err), 500)
			return
		}
	}

	// Register blob ref for ACL
	fresh, err := s.ledger.RegisterBlobRef(acct.ID, h, int64(len(raw)), kind)
	if err != nil {
		s.refundBytePorto(account, feeMsat, hexSha)
		http.Error(w, fmt.Sprintf(`{"error":"blob ref: %v"}`, err), 500)
		return
	}
	if !fresh && feeMsat > 0 {
		// dedup race (parallel upload): return the second charge
		s.refundBytePorto(account, feeMsat, hexSha)
		feeMsat = 0
	}

	json.NewEncoder(w).Encode(map[string]any{
		"sha256_hex":    hexSha,
		"bytes_written": len(raw),
		"charged_msat":  feeMsat,
	})
}

// ratePtr: tax stamp for value bookings (§25 G1), nil = unrated.
func (s *Server) ratePtr() *ledger.RateStamp {
	if s.rateFeed == nil {
		return nil
	}
	if st, ok := s.rateFeed.Current(); ok {
		return &st
	}
	return nil
}

// refundBytePorto: infrastructure error AFTER charging → money back
// (txlog kind='fee', ref='refund:blob:…' — visible in the statement).
func (s *Server) refundBytePorto(account string, msat int64, shaHex string) {
	if msat <= 0 {
		return
	}
	if err := s.ledger.ApplyDeltaMeta(account, msat, ledger.KindFee, "refund:blob:"+shaHex, "btc", s.ratePtr()); err != nil {
		log.Printf("byte-porto refund %s: %v", shaHex, err)
	}
}

// verifyManifestChunks enforces the manifest trust boundary (§30.2): every
// declared chunk must exist on disk, belong to the uploader (blob_refs ACL)
// and the chunk file sizes must sum exactly to the declared total — without
// this a sender could tax a 1000-MB attachment as a 1-MB one.
func (s *Server) verifyManifestChunks(accountID int64, man ChunkManifest) bool {
	var sum int64
	for _, sha := range man.Chunks {
		ok, err := s.ledger.HasBlobAccess(accountID, sha)
		if err != nil || !ok {
			return false
		}
		shaHex := hex.EncodeToString(sha[:]) // canonical lowercase path
		fi, err := os.Stat(s.cfg.DataDir + "/blob/" + shaHex[:2] + "/" + shaHex)
		if err != nil || !fi.Mode().IsRegular() {
			return false
		}
		sum += fi.Size()
		if sum > man.Size {
			return false // can never match the declared total anymore
		}
	}
	return sum == man.Size
}

// --- POST /v1/porto/quote (§30.2): read-only byte-postage quote for a
// logical attachment size, asked BEFORE uploading/sending so the user can
// confirm the postage. No booking, no storage — pure price lookup. ---
func (s *Server) handlePortoQuote(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	var req struct {
		Bytes *int64 `json:"bytes"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		http.Error(w, `{"error":"read body"}`, 500)
		return
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Bytes == nil || *req.Bytes < 0 || *req.Bytes > MaxManifestVolume {
		http.Error(w, `{"error":"bytes must be in 0..4GiB"}`, 400)
		return
	}
	rate, ok := s.rateFeed.Current()
	if !ok {
		http.Error(w, `{"error":"no exchange rate — byte-porto unavailable"}`, 503)
		return
	}
	feeMsat := BytePortoStaffelMsat(*req.Bytes, rate.MEurPerBtc)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"bytes":             *req.Bytes,
		"fee_msat":          feeMsat,
		"fee_sats":          (feeMsat + 999) / 1000,
		"rate_meur_per_btc": rate.MEurPerBtc,
		"staffel":           staffelSchedule(),
	})
}

// --- GET /v1/blob/{sha256} (Etappe 4a: ACL check) ---

// handleState GET/PUT /v1/state — encrypted state slot per account (M2.5).
func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	account := r.Header.Get("X-Bmail-Account")
	acct, err := s.ledger.GetAccount(account)
	if err != nil {
		http.Error(w, `{"error":"account not found"}`, 404)
		return
	}
	switch r.Method {
	case "GET":
		v, blob, err := s.ledger.GetState(acct.ID)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"%v"}`, err), 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"version":   v,
			"state_b64": base64.StdEncoding.EncodeToString(blob),
		})
	case "PUT":
		var req struct {
			ExpectVersion int64  `json:"expect_version"`
			StateB64      string `json:"state_b64"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"bad json"}`, 400)
			return
		}
		blob, err := base64.StdEncoding.DecodeString(req.StateB64)
		if err != nil {
			http.Error(w, `{"error":"bad state_b64"}`, 400)
			return
		}
		if len(blob) > 256*1024 {
			http.Error(w, `{"error":"state too large"}`, 413)
			return
		}
		v, err := s.ledger.PutState(acct.ID, req.ExpectVersion, blob)
		if errors.Is(err, ledger.ErrConflict) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(409)
			json.NewEncoder(w).Encode(map[string]any{"error": "version conflict", "version": v})
			return
		}
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"%v"}`, err), 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"version": v})
	default:
		http.Error(w, `{"error":"method not allowed"}`, 405)
	}
}

func (s *Server) handleBlobGet(w http.ResponseWriter, r *http.Request) {
	account := r.Header.Get("X-Bmail-Account")
	hexSha := strings.TrimPrefix(r.URL.Path, "/v1/blob/")
	if len(hexSha) != 64 {
		http.Error(w, `{"error":"invalid sha256 hex"}`, 400)
		return
	}

	// ACL: only accounts with a blob_ref can download
	acct, err := s.ledger.GetAccount(account)
	if err != nil {
		http.Error(w, `{"error":"account not found"}`, 404)
		return
	}
	shaBytes, err := hex.DecodeString(hexSha)
	if err != nil || len(shaBytes) != 32 {
		http.Error(w, `{"error":"invalid sha256"}`, 400)
		return
	}
	var sha32 [32]byte
	copy(sha32[:], shaBytes)

	defer s.ledger.MarkBlobDownloaded(acct.ID, sha32) // shortcut: ACL pass = pickup attempt

	ok, err := s.ledger.HasBlobAccess(acct.ID, sha32)
	if err != nil {
		http.Error(w, `{"error":"ledger"}`, 500)
		return
	}
	if !ok {
		http.Error(w, `{"error":"blob not accessible"}`, 403)
		return
	}

	dir := s.cfg.DataDir + "/blob/" + hexSha[:2]
	path := dir + "/" + hexSha
	data, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, `{"error":"blob not found"}`, 404)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
	w.Write(data)
}

// GET /v1/relay/blob/{sha} — relay-to-relay blob mirror (spec 6.4, M2a).
func (s *Server) relayBlob(w http.ResponseWriter, r *http.Request) {
	if s.cfg.RelaySecret == "" || r.Header.Get("X-Relay-Secret") != s.cfg.RelaySecret {
		http.Error(w, `{"error":"relay auth"}`, 401)
		return
	}
	hexSha := strings.TrimPrefix(r.URL.Path, "/v1/relay/blob/")
	if len(hexSha) != 64 {
		http.Error(w, `{"error":"bad sha"}`, 400)
		return
	}
	path := s.cfg.DataDir + "/blob/" + hexSha[:2] + "/" + hexSha
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, `{"error":"not found"}`, 404)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	io.Copy(w, f)
}
