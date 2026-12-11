// Wallet: Lightning top-up/withdrawal + LUD-16 Lightning address.
// POST /v1/topup + POST /v1/withdraw (auth), GET /.well-known/lnurlp/{name} (public).
// Crediting the top-up does NOT happen here but in the relayd ingest
// (settled invoice with memo "bmail-topup:ACCOUNT" → ledger.KindTopup).
package relaysrv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lightningmail/relay/internal/ledger"
)

// --- POST /v1/topup: create a Bolt11 invoice for the own account ---
func (s *Server) handleTopup(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	account := r.Header.Get("X-Bmail-Account")
	var req struct {
		AmountSats int64 `json:"amount_sats"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || req.AmountSats < 1 || req.AmountSats > 10_000_000 {
		http.Error(w, `{"error":"amount_sats must be 1..10000000"}`, 400)
		return
	}
	if s.ln == nil {
		http.Error(w, `{"error":"lnd unavailable"}`, 503)
		return
	}
	payReq, rHash, err := s.ln.AddInvoice(r.Context(), req.AmountSats, "bmail-topup:"+account)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"lnd: %v"}`, err), 502)
		return
	}
	resp := map[string]any{
		"payment_request": payReq,
		"r_hash":          rHash,
		"amount_sats":     req.AmountSats,
	}
	// BIP-21 unified top-up (§30.1): one URI for on-chain AND Lightning.
	// Additive — if the on-chain leg fails, the Bolt11-only response above
	// still works for existing clients.
	if addr, aerr := s.ln.NewAddress(r.Context()); aerr != nil {
		log.Printf("topup: newaddress %s: %v", account, aerr)
	} else if rerr := s.ledger.RegisterTopupAddress(addr, account); rerr != nil {
		log.Printf("topup: register address %s: %v", account, rerr)
	} else {
		resp["onchain_address"] = addr
		resp["bip21_uri"] = bip21URI(addr, payReq, req.AmountSats)
		// recommendation only (UTXO consolidation, §30.1) — not enforced
		resp["onchain_min_sats"] = 20000
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// bip21URI builds "bitcoin:<addr>?amount=<btc>&lightning=<bolt11>" per BIP-21.
// amount is denominated in BTC; Bolt11 is bech32 (query-safe), escaped anyway.
func bip21URI(addr, payReq string, amtSats int64) string {
	btc := strconv.FormatFloat(float64(amtSats)/1e8, 'f', -1, 64)
	return "bitcoin:" + addr + "?amount=" + btc + "&lightning=" + url.QueryEscape(payReq)
}

// --- POST /v1/withdraw: pay a Bolt11 invoice from the balance ---
// Order as with postage: debit first, then pay; payment errors refund.
func (s *Server) handleWithdraw(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	account := r.Header.Get("X-Bmail-Account")
	var req struct {
		PaymentRequest string `json:"payment_request"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || strings.TrimSpace(req.PaymentRequest) == "" {
		http.Error(w, `{"error":"payment_request required"}`, 400)
		return
	}
	if s.ln == nil {
		http.Error(w, `{"error":"lnd unavailable"}`, 503)
		return
	}
	amtSats, payHash, err := s.ln.DecodePayReq(r.Context(), req.PaymentRequest)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"decode: %v"}`, err), 400)
		return
	}
	if amtSats <= 0 {
		http.Error(w, `{"error":"invalid invoice amount"}`, 400)
		return
	}
	// Reserve invoice amount + max 0.3% routing fee from sender; refund unused fee after settle.
	feeReserveMsat := MaxRoutingFeeMsat(amtSats)
	totalDebitMsat := amtSats*1000 + feeReserveMsat
	if err := s.ledger.ApplyDeltaMeta(account, -totalDebitMsat, ledger.KindWithdraw, "withdraw:"+payHash, "btc", s.ratePtr()); err != nil {
		if errors.Is(err, ledger.ErrInsufficient) {
			http.Error(w, `{"error":"insufficient balance"}`, 402)
			return
		}
		http.Error(w, fmt.Sprintf(`{"error":"ledger: %v"}`, err), 500)
		return
	}
	// Detached context so a client disconnect cannot abort LND mid-flight and trigger a double-spend refund.
	payCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	preimage, feeMsat, confirmedFailed, err := s.ln.PayInvoice(payCtx, req.PaymentRequest)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if confirmedFailed {
			_ = s.ledger.ApplyDeltaMeta(account, totalDebitMsat, ledger.KindWithdraw, "refund:withdraw:"+payHash, "btc", s.ratePtr())
			w.WriteHeader(502)
			json.NewEncoder(w).Encode(map[string]string{"error": "pay: " + err.Error()})
			return
		}
		// Ambiguous outcome (timeout/process kill): do NOT auto-refund to prevent double-spend.
		w.WriteHeader(504)
		json.NewEncoder(w).Encode(map[string]string{"error": "payment status uncertain — check history before retrying: " + err.Error()})
		return
	}
	if unused := feeReserveMsat - feeMsat; unused > 0 {
		_ = s.ledger.ApplyDeltaMeta(account, unused, ledger.KindWithdraw, "refund:withdraw-fee:"+payHash, "btc", s.ratePtr())
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"amount_sats":  amtSats,
		"fee_msat":     feeMsat,
		"preimage":     preimage,
		"payment_hash": payHash,
	})
}

// --- GET /.well-known/lnurlp/{name}: LUD-06/LUD-16 Lightning Address ---
// Without ?amount: metadata doc; with ?amount (msat): Bolt11 invoice (top-up of the account).
func (s *Server) handleLNURLP(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/.well-known/lnurlp/")
	if name == "" || strings.Contains(name, "/") || name != strings.ToLower(name) {
		http.Error(w, `{"status":"ERROR","reason":"bad path"}`, 400)
		return
	}
	if _, err := s.ledger.GetAccount(name); err != nil {
		http.Error(w, `{"error":"unknown user"}`, 404)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	meta, _ := json.Marshal([][]string{
		{"text/plain", "Lightningmail top-up for " + name},
		{"text/identifier", name + "@" + s.oidcDomain()},
	})
	if amtStr := r.URL.Query().Get("amount"); amtStr != "" {
		amtMsat, err := strconv.ParseInt(amtStr, 10, 64)
		if err != nil || amtMsat < 1000 || amtMsat > 10_000_000_000 {
			http.Error(w, `{"status":"ERROR","reason":"amount must be 1000..10000000000 msat"}`, 400)
			return
		}
		if s.ln == nil {
			json.NewEncoder(w).Encode(map[string]any{"status": "ERROR", "reason": "LND unavailable"})
			return
		}
		payReq, _, err := s.ln.AddInvoice(r.Context(), amtMsat/1000, "bmail-topup:"+name)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]any{"status": "ERROR", "reason": fmt.Sprintf("%v", err)})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"pr": payReq, "routes": []any{}})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"tag":         "payRequest",
		"callback":    s.oidcIssuer() + "/.well-known/lnurlp/" + name,
		"minSendable": 1000,
		"maxSendable": 10000000000,
		"metadata":    string(meta),
	})
}
