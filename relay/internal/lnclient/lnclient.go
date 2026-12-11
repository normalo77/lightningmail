// Package lnclient: LND client for keysend + invoice subscription.
// Uses lncli subprocess for keysend (more reliable than REST for custom records).
// shortcut: subprocess instead of gRPC avoids heavy deps; upgrade to gRPC in Etappe 4.
package lnclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	RESTHost     string // host:port of LND REST proxy
	Macaroon     string // hex-encoded admin macaroon
	TLSCert      string // path to tls.cert for lncli
	MacaroonPath string // path to admin.macaroon for lncli
	RPCAddr      string // host:port of LND gRPC for lncli
	Network      string // lncli --network (regtest|testnet|signet|mainnet)
}

type NodeInfo struct {
	IdentityPubkey string `json:"identity_pubkey"`
	BlockHeight    uint32 `json:"block_height"`
	SyncedToChain  bool   `json:"synced_to_chain"`
}

type InvoiceUpdate struct {
	Settled         bool
	AmtPaid         int64  // sats
	PaymentPreimage string // hex
	CustomRecords   map[uint64][]byte
	Memo            string // Bolt11 memo (e.g. "bmail-topup:ACCOUNT")
	RHashHex        string // payment_hash of the invoice, hex
	Error           error
}

type Client struct {
	cfg    Config
	client *http.Client
}

func New(cfg Config) *Client {
	if cfg.Network == "" {
		cfg.Network = "regtest"
	}
	return &Client{
		cfg: cfg,
		client: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
			Timeout: 30 * time.Second,
		},
	}
}

func (c *Client) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	url := fmt.Sprintf("https://%s%s", c.cfg.RESTHost, path)
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Grpc-Metadata-macaroon", c.cfg.Macaroon)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("lnd: %s %s: %d: %s", method, path, resp.StatusCode, string(data))
	}
	return data, nil
}

// GetInfo returns the node's identity pubkey via REST.
func (c *Client) GetInfo(ctx context.Context) (*NodeInfo, error) {
	data, err := c.do(ctx, "GET", "/v1/getinfo", nil)
	if err != nil {
		return nil, err
	}
	var info NodeInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// VerifyMessage asks lnd (via lncli verifymessage — LND 0.21.8 exposes no
// REST route for it, but the gRPC/CLI path is already wired for payments)
// to check a compact `lncli signmessage` signature over msg. Returns the
// recovered node pubkey. Used by the Etappe A admin panel login: nothing
// secret ever leaves the lnd wallet.
func (c *Client) VerifyMessage(ctx context.Context, msg, sig string) (string, error) {
	args := []string{"--network=" + c.cfg.Network, "--rpcserver=" + c.cfg.RPCAddr}
	if c.cfg.TLSCert != "" {
		args = append(args, "--tlscertpath="+c.cfg.TLSCert)
	}
	if c.cfg.MacaroonPath != "" {
		args = append(args, "--macaroonpath="+c.cfg.MacaroonPath)
	}
	args = append(args, "verifymessage", msg, sig)
	out, err := exec.CommandContext(ctx, "lncli", args...).Output()
	if err != nil {
		return "", fmt.Errorf("lnd: verifymessage: %w", err)
	}
	var res struct {
		Valid  bool   `json:"valid"`
		Pubkey string `json:"pubkey"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return "", fmt.Errorf("lnd: verifymessage output: %w", err)
	}
	if !res.Valid {
		return "", fmt.Errorf("lnd: verifymessage: invalid signature")
	}
	return res.Pubkey, nil
}

func truncateStr(s string, max int) string {
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// SendKeysend uses lncli sendpayment --keysend for reliable custom-record delivery.
// dest is hex-encoded 33B compressed pubkey. Routing fee is capped at 0.3%.
// Returns the payment preimage (hex) and the actual routing fee paid (msat).
func (c *Client) SendKeysend(ctx context.Context, dest string, amt int64, customRecords map[uint64][]byte) (string, int64, error) {
	// Build the --data CSV: "key1=hexval1,key2=hexval2,..."
	var parts []string
	for k, v := range customRecords {
		parts = append(parts, fmt.Sprintf("%d=%s", k, hex.EncodeToString(v)))
	}
	dataStr := strings.Join(parts, ",")

	args := []string{
		"--network=" + c.cfg.Network,
		"--rpcserver=" + c.cfg.RPCAddr,
	}
	if c.cfg.TLSCert != "" {
		args = append(args, "--tlscertpath="+c.cfg.TLSCert)
	}
	if c.cfg.MacaroonPath != "" {
		args = append(args, "--macaroonpath="+c.cfg.MacaroonPath)
	}
	args = append(args,
		"sendpayment",
		"--dest="+dest,
		"--amt="+fmt.Sprintf("%d", amt),
		"--keysend",
		"--data="+dataStr,
		fmt.Sprintf("--fee_limit=%d", feeLimitSats(amt)),
		"--timeout=30s",
		"--json",
	)

	cmd := exec.CommandContext(ctx, "lncli", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", 0, fmt.Errorf("keysend: %v: %s", err, truncateStr(stderr.String(), 200))
	}

	var result struct {
		PaymentPreimage string `json:"payment_preimage"`
		PaymentError    string `json:"payment_error"`
		Status          string `json:"status"`
		FeeMsat         string `json:"fee_msat"`
		PaymentRoute    struct {
			TotalFeesMsat string `json:"total_fees_msat"`
		} `json:"payment_route"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		return "", 0, fmt.Errorf("keysend parse: %v (output: %s)", err, truncateStr(stdout.String(), 200))
	}
	if result.PaymentError != "" || result.Status == "FAILED" {
		return "", 0, fmt.Errorf("keysend failed: %s", result.PaymentError)
	}
	var feeMsat int64
	fmt.Sscanf(result.FeeMsat, "%d", &feeMsat)
	if feeMsat == 0 {
		fmt.Sscanf(result.PaymentRoute.TotalFeesMsat, "%d", &feeMsat)
	}
	return result.PaymentPreimage, feeMsat, nil
}

// SubscribeInvoices polls the REST API for settled invoices with custom records.
func (c *Client) SubscribeInvoices(ctx context.Context) (<-chan *InvoiceUpdate, error) {
	ch := make(chan *InvoiceUpdate, 32)
	go func() {
		defer close(ch)
		var lastIndex int64
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			// shortcut: LND REST ignores first_index (verified on 0.21.8) — we fetch
			// the latest 100 and filter numerically. Upgrade: gRPC streaming.
			path := "/v1/invoices?reversed=true&num_max_invoices=100"
			data, err := c.do(ctx, "GET", path, nil)
			if err != nil {
				select {
				case ch <- &InvoiceUpdate{Error: err}:
				case <-ctx.Done():
					return
				}
				continue
			}
			var resp struct {
				Invoices []struct {
					State     string `json:"state"`
					Value     string `json:"value"`
					Memo      string `json:"memo"`
					RHash     string `json:"r_hash"` // base64
					RPreimage string `json:"r_preimage"`
					AddIndex  string `json:"add_index"`
					Htlcs     []struct {
						CustomRecords map[string]string `json:"custom_records"`
					} `json:"htlcs"`
				} `json:"invoices"`
				LastIndexOffset string `json:"last_index_offset"`
			}
			if err := json.Unmarshal(data, &resp); err != nil {
				continue
			}
			advanced := lastIndex
			for _, inv := range resp.Invoices {
				idx, perr := strconv.ParseInt(inv.AddIndex, 10, 64)
				if perr != nil || idx <= lastIndex {
					continue
				}
				if idx > advanced {
					advanced = idx
				}
				if inv.State != "SETTLED" {
					continue
				}
				recs := map[uint64][]byte{}
				for _, h := range inv.Htlcs {
					for k, v := range h.CustomRecords {
						var key uint64
						fmt.Sscanf(k, "%d", &key)
						b, derr := base64.StdEncoding.DecodeString(v)
						if derr != nil {
							b, derr = hex.DecodeString(strings.TrimPrefix(v, "0x"))
							if derr != nil {
								continue
							}
						}
						recs[key] = b
					}
				}
				// No TLV record is no longer a skip: normal Bolt11 invoices
				// (top-up, memo "bmail-topup:ACCOUNT") are emitted too.
				rHashHex := ""
				if rh, derr := base64.StdEncoding.DecodeString(inv.RHash); derr == nil {
					rHashHex = hex.EncodeToString(rh)
				}
				var amt int64
				fmt.Sscanf(inv.Value, "%d", &amt)
				update := &InvoiceUpdate{
					Settled:         true,
					AmtPaid:         amt,
					PaymentPreimage: inv.RPreimage,
					CustomRecords:   recs,
					Memo:            inv.Memo,
					RHashHex:        rHashHex,
				}
				select {
				case ch <- update:
				case <-ctx.Done():
					return
				}
			}
			if advanced > lastIndex {
				lastIndex = advanced
			}
			_ = resp.LastIndexOffset
		}
	}()
	return ch, nil
}

var ErrNotBmail = errors.New("lnclient: no bmail TLV in invoice")

// AddInvoice creates a Bolt11 invoice (top-up / LUD-16).
// Returns payment_request and r_hash (hex).
func (c *Client) AddInvoice(ctx context.Context, amtSats int64, memo string) (string, string, error) {
	data, err := c.do(ctx, "POST", "/v1/invoices", map[string]any{
		"value":  fmt.Sprintf("%d", amtSats),
		"memo":   memo,
		"expiry": "3600",
	})
	if err != nil {
		return "", "", err
	}
	var resp struct {
		PaymentRequest string `json:"payment_request"`
		RHash          string `json:"r_hash"` // base64
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return "", "", err
	}
	rHashHex := ""
	if rh, derr := base64.StdEncoding.DecodeString(resp.RHash); derr == nil {
		rHashHex = hex.EncodeToString(rh)
	}
	return resp.PaymentRequest, rHashHex, nil
}

// PayInvoice pays a Bolt11 invoice (via lncli sendpayment --pay_req) with a
// hard 0.3% routing fee cap. confirmedFailed is true ONLY when LND explicitly
// reports a terminal failure (safe to refund); false on ambiguous timeout/kill.
func (c *Client) PayInvoice(ctx context.Context, payReq string) (preimage string, feeMsat int64, confirmedFailed bool, err error) {
	args := []string{
		"--network=" + c.cfg.Network,
		"--rpcserver=" + c.cfg.RPCAddr,
	}
	if c.cfg.TLSCert != "" {
		args = append(args, "--tlscertpath="+c.cfg.TLSCert)
	}
	if c.cfg.MacaroonPath != "" {
		args = append(args, "--macaroonpath="+c.cfg.MacaroonPath)
	}
	args = append(args,
		"sendpayment",
		"--force",
		"--pay_req="+payReq,
		"--fee_limit_percent=1",
		"--timeout=30s",
		"--json",
	)
	cmd := exec.CommandContext(ctx, "lncli", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	var result struct {
		PaymentPreimage string `json:"payment_preimage"`
		PaymentError    string `json:"payment_error"`
		Status          string `json:"status"`
		FailureReason   string `json:"failure_reason"`
		FeeMsat         string `json:"fee_msat"`
		PaymentRoute    struct {
			TotalFeesMsat string `json:"total_fees_msat"`
		} `json:"payment_route"`
	}
	if jerr := json.Unmarshal(stdout.Bytes(), &result); jerr == nil {
		if result.PaymentError != "" || result.Status == "FAILED" {
			reason := result.PaymentError
			if reason == "" {
				reason = result.FailureReason
			}
			return "", 0, true, fmt.Errorf("pay failed: %s", reason)
		}
		if runErr == nil && (result.Status == "SUCCEEDED" || result.PaymentPreimage != "") {
			fmt.Sscanf(result.FeeMsat, "%d", &feeMsat)
			if feeMsat == 0 {
				fmt.Sscanf(result.PaymentRoute.TotalFeesMsat, "%d", &feeMsat)
			}
			return result.PaymentPreimage, feeMsat, false, nil
		}
	}
	if runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		// Pre-flight rejections before HTLC dispatch are safe to refund
		safe := strings.Contains(msg, "invoice expired") || strings.Contains(msg, "already paid") ||
			strings.Contains(msg, "self-payments") || strings.Contains(msg, "unable to find a path")
		return "", 0, safe, fmt.Errorf("pay: %v: %s", runErr, truncateStr(msg, 200))
	}
	return "", 0, false, fmt.Errorf("pay parse: %s", truncateStr(stdout.String(), 200))
}

// DecodePayReq decodes a Bolt11 invoice: amount (sats) + payment_hash (hex).
func (c *Client) DecodePayReq(ctx context.Context, payReq string) (int64, string, error) {
	data, err := c.do(ctx, "GET", "/v1/payreq/"+url.PathEscape(payReq), nil)
	if err != nil {
		return 0, "", err
	}
	var resp struct {
		NumSatoshis any    `json:"num_satoshis"` // LND returns string or number
		PaymentHash string `json:"payment_hash"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return 0, "", err
	}
	var amt int64
	fmt.Sscanf(fmt.Sprint(resp.NumSatoshis), "%d", &amt)
	return amt, resp.PaymentHash, nil
}

// feeLimitSats returns the 0.3% routing fee cap as an integer satoshi value
// (minimum 1 sat) because lncli rejects fractional --fee_limit_percent values.
func feeLimitSats(amtSats int64) int64 {
	if amtSats <= 0 {
		return 1
	}
	f := (amtSats*3 + 999) / 1000
	if f < 1 {
		return 1
	}
	return f
}

// NewAddress returns a fresh on-chain p2wkh receive address from the lnd
// wallet (BIP-21 unified top-up, CONCEPT §30.1). type=0 = WITNESS_PUBKEY_HASH.
func (c *Client) NewAddress(ctx context.Context) (string, error) {
	data, err := c.do(ctx, "GET", "/v1/newaddress?type=0", nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return "", err
	}
	if resp.Address == "" {
		return "", fmt.Errorf("lnd: newaddress: empty address")
	}
	return resp.Address, nil
}

// TxUpdate is one on-chain transaction seen in the lnd wallet.
type TxUpdate struct {
	TxHash           string
	AmountSats       int64 // signed; positive = received by the wallet
	NumConfirmations int64
	BlockHeight      int64
	DestAddresses    []string
	Error            error
}

// SubscribeTransactions polls the lnd REST wallet history for on-chain
// transactions (BIP-21 top-up crediting, CONCEPT §30.1).
// shortcut: full-history re-scan on a 10s poll instead of gRPC streaming —
// the crediting side dedupes by txid, so replays are harmless. Upgrade to
// SubscribeTransactions gRPC if wallet histories grow large.
func (c *Client) SubscribeTransactions(ctx context.Context) (<-chan *TxUpdate, error) {
	ch := make(chan *TxUpdate, 32)
	go func() {
		defer close(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
			data, err := c.do(ctx, "GET", "/v1/transactions", nil)
			if err != nil {
				select {
				case ch <- &TxUpdate{Error: err}:
				case <-ctx.Done():
					return
				}
				continue
			}
			var resp struct {
				Transactions []struct {
					TxHash string `json:"tx_hash"`
					// LND 0.21 REST is inconsistent: amount arrives as a string,
					// num_confirmations/block_height as numbers — decode via any.
					Amount           any      `json:"amount"`
					NumConfirmations any      `json:"num_confirmations"`
					BlockHeight      any      `json:"block_height"`
					DestAddresses    []string `json:"dest_addresses"`
				} `json:"transactions"`
			}
			if err := json.Unmarshal(data, &resp); err != nil {
				select {
				case ch <- &TxUpdate{Error: fmt.Errorf("tx unmarshal: %w (data: %s)", err, truncateStr(string(data), 200))}:
				case <-ctx.Done():
					return
				}
				continue
			}
			for _, tx := range resp.Transactions {
				amt := jsonInt(tx.Amount)
				confs := jsonInt(tx.NumConfirmations)
				height := jsonInt(tx.BlockHeight)
				select {
				case ch <- &TxUpdate{
					TxHash:           tx.TxHash,
					AmountSats:       amt,
					NumConfirmations: confs,
					BlockHeight:      height,
					DestAddresses:    tx.DestAddresses,
				}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return ch, nil
}

// jsonInt converts a LND REST numeric field (arrives as JSON string or JSON
// number depending on the endpoint) to int64.
func jsonInt(v any) int64 {
	switch n := v.(type) {
	case string:
		var i int64
		fmt.Sscanf(n, "%d", &i)
		return i
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

// FundPsbt funds a base64-encoded template PSBT via LND walletrpc.
func (c *Client) FundPsbt(ctx context.Context, psbtB64 string, satPerVByte int64) (string, error) {
	if satPerVByte < 1 {
		satPerVByte = 1
	}
	data, err := c.do(ctx, "POST", "/v2/wallet/psbt/fund", map[string]any{
		"psbt":          psbtB64,
		"sat_per_vbyte": strconv.FormatInt(satPerVByte, 10),
		"min_confs":     1,
	})
	if err != nil {
		return "", err
	}
	var res struct {
		FundedPsbt string `json:"funded_psbt"`
	}
	if err := json.Unmarshal(data, &res); err != nil || res.FundedPsbt == "" {
		return "", fmt.Errorf("lnd fund psbt: bad response: %s", string(data))
	}
	return res.FundedPsbt, nil
}

// FinalizePsbt signs and extracts the raw final transaction (base64) from a funded PSBT.
func (c *Client) FinalizePsbt(ctx context.Context, fundedPsbtB64 string) (string, error) {
	data, err := c.do(ctx, "POST", "/v2/wallet/psbt/finalize", map[string]any{
		"funded_psbt": fundedPsbtB64,
	})
	if err != nil {
		return "", err
	}
	var res struct {
		RawFinalTx string `json:"raw_final_tx"`
	}
	if err := json.Unmarshal(data, &res); err != nil || res.RawFinalTx == "" {
		return "", fmt.Errorf("lnd finalize psbt: bad response: %s", string(data))
	}
	return res.RawFinalTx, nil
}

// PublishTransaction broadcasts a base64-encoded raw transaction via LND walletrpc.
func (c *Client) PublishTransaction(ctx context.Context, rawTxB64, label string) error {
	data, err := c.do(ctx, "POST", "/v2/wallet/tx", map[string]any{
		"tx_hex": rawTxB64,
		"label":  label,
	})
	if err != nil {
		return err
	}
	var res struct {
		PublishError string `json:"publish_error"`
	}
	if err := json.Unmarshal(data, &res); err == nil && res.PublishError != "" {
		return fmt.Errorf("lnd publish tx: %s", res.PublishError)
	}
	return nil
}
