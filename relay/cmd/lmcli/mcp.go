package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/lm1/envelope"
)

const (
	mcpDefaultProtocol = "2024-11-05"
	mcpServerVersion   = "1.0.6"
	mcpDefaultMaxSats  = 500
)

type mcpConfig struct {
	home     string
	relay    string
	account  string
	keyFile  string
	maxSats  int64 // 0 disables the per-message postage+tip cap
	readOnly bool
}

type mcpServer struct {
	cfg  mcpConfig
	sess *session
}

// cmdMCP starts a Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
func cmdMCP(home string, args []string) {
	cfg := mcpConfig{
		home:    home,
		relay:   strings.TrimRight(relayURL(), "/"),
		account: os.Getenv("BMAIL_ACCOUNT"),
		keyFile: os.Getenv("BMAIL_KEY_FILE"),
		maxSats: mcpDefaultMaxSats,
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--read-only":
			cfg.readOnly = true
		case "--max-sats":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "mcp: --max-sats requires an integer")
				os.Exit(1)
			}
			v, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || v < 0 {
				fmt.Fprintln(os.Stderr, "mcp: --max-sats must be >= 0")
				os.Exit(1)
			}
			cfg.maxSats = v
			i++
		case "-h", "--help":
			fmt.Fprintln(os.Stderr, "usage: lmcli mcp [--max-sats N] [--read-only]")
			fmt.Fprintln(os.Stderr, "env: BMAIL_RELAY, BMAIL_ACCOUNT, BMAIL_HOME, BMAIL_KEY_FILE, BMAIL_KEYPASS")
			return
		default:
			fmt.Fprintf(os.Stderr, "mcp: unknown flag %s\n", args[i])
			os.Exit(1)
		}
	}
	srv := &mcpServer{cfg: cfg}
	if err := srv.serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "mcp: %v\n", err)
		os.Exit(1)
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (m *mcpServer) serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	// Allow large encrypted mail bodies up to 4 MiB over stdio.
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}
		// JSON-RPC notifications omit id and must not receive a response.
		if len(req.ID) == 0 || string(bytes.TrimSpace(req.ID)) == "null" && strings.HasPrefix(req.Method, "notifications/") {
			continue
		}
		resp := m.handleRPC(req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (m *mcpServer) handleRPC(req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		ver := p.ProtocolVersion
		if ver == "" {
			ver = mcpDefaultProtocol
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ver,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "lightningmail-mcp", "version": mcpServerVersion},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": m.toolDefs()}}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		text, err := m.callTool(p.Name, p.Arguments)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"content": []map[string]string{{"type": "text", "text": err.Error()}},
					"isError": true,
				},
			}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]string{{"type": "text", "text": text}},
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (m *mcpServer) toolDefs() []map[string]any {
	return []map[string]any{
		{
			"name":        "lm_profile",
			"description": "Look up a recipient's secp256k1 public key and Lightning postage rates (local or federated name@domain).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"address": map[string]any{"type": "string", "description": "Recipient address (name or name@domain)"},
				},
				"required": []string{"address"},
			},
		},
		{
			"name":        "lm_balance",
			"description": "Return the authenticated mailbox balance in millisatoshis and satoshis.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "lm_inbox",
			"description": "Fetch and decrypt messages from the lightningmail inbox (newest first).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"after": map[string]any{"type": "integer", "description": "Only return messages with seq > after (default 0)"},
					"limit": map[string]any{"type": "integer", "description": "Maximum number of messages to return (default 20, max 100)"},
				},
			},
		},
		{
			"name":        "lm_send",
			"description": "Encrypt, sign, and send a lightningmail message with Lightning postage. Enforces --max-sats spend cap.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"to":         map[string]any{"type": "string", "description": "Recipient address (name or name@domain)"},
					"subject":    map[string]any{"type": "string", "description": "Message subject"},
					"body":       map[string]any{"type": "string", "description": "Plaintext message body"},
					"tip_sats":   map[string]any{"type": "integer", "description": "Optional satoshi enclosure (0..5000)"},
					"hold_until": map[string]any{"type": "integer", "description": "Optional Unix timestamp for timelock delivery (tag 0x0B)"},
					"signup":     map[string]any{"type": "boolean", "description": "Send postage advance (tag 0x0A, welcome_sats) for service sign-ups"},
				},
				"required": []string{"to", "subject", "body"},
			},
		},
		{
			"name":        "lm_statement",
			"description": "Fetch the hash-chained account ledger statement (JSON) showing postage, top-ups, and fees.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"from": map[string]any{"type": "string", "description": "Optional ISO start date (YYYY-MM-DD)"},
					"to":   map[string]any{"type": "string", "description": "Optional ISO end date (YYYY-MM-DD)"},
				},
			},
		},
	}
}

// ensureAuth lazily loads the local private key and authenticates with the relay.
// Never prompts on stdin because stdin carries the MCP JSON-RPC stream.
func (m *mcpServer) ensureAuth(force bool) (*session, error) {
	if m.sess != nil && !force {
		return m.sess, nil
	}
	keyPath := m.cfg.keyFile
	if keyPath == "" {
		if m.cfg.account == "" {
			return nil, errors.New("set BMAIL_ACCOUNT (or BMAIL_KEY_FILE) in MCP server env")
		}
		keyPath = m.cfg.home + "/" + m.cfg.account + ".key"
	}
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", keyPath, err)
	}
	defer clear(keyData)

	var privKeyData []byte
	privKeyData = keyData
	priv, err := loadKeyNonInteractive(privKeyData)
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().SerializeCompressed())
	challengeTarget := m.cfg.account
	if challengeTarget == "" {
		challengeTarget = pubHex
	}
	digest := crypto.AuthDigest([]byte("bmail-auth-v1:" + challengeTarget))
	sig, err := crypto.Sign(priv, digest)
	if err != nil {
		return nil, fmt.Errorf("sign auth challenge: %w", err)
	}
	authReq, _ := json.Marshal(map[string]string{
		"address":    m.cfg.account,
		"pubkey_hex": pubHex,
		"sig":        hex.EncodeToString(sig),
	})
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Post(m.cfg.relay+"/v1/auth", "application/json", bytes.NewReader(authReq))
	if err != nil {
		return nil, fmt.Errorf("auth request: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("auth failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var authResp struct {
		Token   string `json:"token"`
		Address string `json:"address"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil || authResp.Token == "" {
		return nil, errors.New("auth: relay returned no token")
	}
	acct := m.cfg.account
	if acct == "" {
		acct = authResp.Address
	}
	m.sess = &session{
		client:  client,
		relay:   m.cfg.relay,
		token:   authResp.Token,
		priv:    priv,
		account: acct,
	}
	return m.sess, nil
}

func loadKeyNonInteractive(data []byte) (*btcec.PrivateKey, error) {
	if !crypto.IsWrapped(string(data)) {
		return crypto.LoadPrivatePEM(data)
	}
	pass := os.Getenv("BMAIL_KEYPASS")
	if pass == "" {
		return nil, errors.New("wrapped key requires BMAIL_KEYPASS env in MCP mode")
	}
	return crypto.LoadKey(data, pass)
}

// authedDo performs an authenticated request and retries once on 401 (e.g. after relay restart).
func (m *mcpServer) authedDo(method, path, contentType string, body []byte) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		s, err := m.ensureAuth(attempt > 0)
		if err != nil {
			return nil, err
		}
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, s.relay+path, rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", s.authHdr())
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := s.client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == 401 && attempt == 0 {
			resp.Body.Close()
			continue
		}
		return resp, nil
	}
	return nil, errors.New("authentication retry exhausted")
}

func (m *mcpServer) callTool(name string, rawArgs json.RawMessage) (string, error) {
	switch name {
	case "lm_profile":
		return m.toolProfile(rawArgs)
	case "lm_balance":
		return m.toolBalance()
	case "lm_inbox":
		return m.toolInbox(rawArgs)
	case "lm_send":
		return m.toolSend(rawArgs)
	case "lm_statement":
		return m.toolStatement(rawArgs)
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

func (m *mcpServer) toolProfile(rawArgs json.RawMessage) (string, error) {
	var args struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Address) == "" {
		return "", errors.New("address is required")
	}
	addr := strings.TrimSpace(args.Address)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(m.cfg.relay + "/v1/profile/" + url.PathEscape(addr))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("profile lookup failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return strings.TrimSpace(string(raw)), nil
}

func (m *mcpServer) toolBalance() (string, error) {
	resp, err := m.authedDo("GET", "/v1/balance", "", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("balance failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var bal struct {
		BalanceMsat int64  `json:"balance_msat"`
		Currency    string `json:"currency"`
	}
	if err := json.Unmarshal(raw, &bal); err != nil {
		return strings.TrimSpace(string(raw)), nil
	}
	out, _ := json.Marshal(map[string]any{
		"account":      m.sess.account,
		"balance_msat": bal.BalanceMsat,
		"balance_sats": bal.BalanceMsat / 1000,
		"currency":     bal.Currency,
	})
	return string(out), nil
}

func (m *mcpServer) toolInbox(rawArgs json.RawMessage) (string, error) {
	var args struct {
		After int64 `json:"after"`
		Limit int   `json:"limit"`
	}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	if args.Limit <= 0 {
		args.Limit = 20
	}
	if args.Limit > 100 {
		args.Limit = 100
	}
	path := fmt.Sprintf("/v1/inbox?after=%d&limit=%d", args.After, args.Limit)
	resp, err := m.authedDo("GET", path, "", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("inbox failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var result struct {
		Messages []struct {
			Seq          int64  `json:"seq"`
			MsgID        string `json:"msg_id_b64"`
			ReceivedAt   int64  `json:"received_at"`
			ReceivedSats int64  `json:"received_sats"`
			EnvelopeB64  string `json:"envelope_b64"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", fmt.Errorf("decode inbox: %w", err)
	}
	type decodedMsg struct {
		Seq          int64             `json:"seq"`
		MsgIDHex     string            `json:"msg_id_hex"`
		ReceivedAt   int64             `json:"received_at"`
		ReceivedSats int64             `json:"received_sats"`
		SenderPubkey string            `json:"sender_pubkey"`
		Subject      string            `json:"subject"`
		Body         string            `json:"body"`
		Headers      map[string]string `json:"headers,omitempty"`
		Error        string            `json:"error,omitempty"`
	}
	msgs := make([]decodedMsg, 0, len(result.Messages))
	for _, rm := range result.Messages {
		dm := decodedMsg{
			Seq:          rm.Seq,
			ReceivedAt:   rm.ReceivedAt,
			ReceivedSats: rm.ReceivedSats,
		}
		envRaw, err := base64.StdEncoding.DecodeString(rm.EnvelopeB64)
		if err != nil {
			dm.Error = "bad base64 envelope"
			msgs = append(msgs, dm)
			continue
		}
		env, err := envelope.Decode(envRaw)
		if err != nil {
			dm.Error = "bad envelope: " + err.Error()
			msgs = append(msgs, dm)
			continue
		}
		dm.MsgIDHex = hex.EncodeToString(env.MsgID[:])
		dm.SenderPubkey = hex.EncodeToString(env.SenderPubkey[:])
		aad := make([]byte, 64)
		copy(aad[:32], env.RecipientHash[:])
		copy(aad[32:], env.MsgID[:])
		pt, err := crypto.DecryptForRecipient(m.sess.priv, env.EphemeralPubkey[:], env.PayloadCiphertext, aad)
		if err != nil {
			dm.Error = "decrypt failed: " + err.Error()
			msgs = append(msgs, dm)
			continue
		}
		var payload struct {
			Subject string            `json:"subject"`
			Body    string            `json:"body"`
			Headers map[string]string `json:"headers"`
		}
		if err := json.Unmarshal(pt, &payload); err != nil {
			dm.Body = string(pt)
		} else {
			dm.Subject = payload.Subject
			dm.Body = payload.Body
			dm.Headers = payload.Headers
		}
		msgs = append(msgs, dm)
	}
	out, _ := json.Marshal(map[string]any{"messages": msgs})
	return string(out), nil
}

func (m *mcpServer) toolSend(rawArgs json.RawMessage) (string, error) {
	if m.cfg.readOnly {
		return "", errors.New("lm_send blocked: MCP server running in --read-only mode")
	}
	var args struct {
		To        string `json:"to"`
		Subject   string `json:"subject"`
		Body      string `json:"body"`
		TipSats   int64  `json:"tip_sats"`
		HoldUntil int64  `json:"hold_until"`
		Signup    bool   `json:"signup"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	recip := strings.TrimSpace(args.To)
	if recip == "" {
		return "", errors.New("to is required")
	}
	if args.TipSats < 0 || args.TipSats > 5000 {
		return "", errors.New("tip_sats must be between 0 and 5000")
	}
	s, err := m.ensureAuth(false)
	if err != nil {
		return "", err
	}

	// Keep @domain intact so the relay performs federated DNS/peer discovery.
	profResp, err := s.client.Get(s.relay + "/v1/profile/" + url.PathEscape(recip))
	if err != nil {
		return "", fmt.Errorf("profile lookup: %w", err)
	}
	profRaw, _ := io.ReadAll(profResp.Body)
	profResp.Body.Close()
	if profResp.StatusCode != 200 {
		return "", fmt.Errorf("profile lookup failed (%d): %s", profResp.StatusCode, strings.TrimSpace(string(profRaw)))
	}
	var profile struct {
		Pubkey      string `json:"pubkey"`
		ForeignSats int64  `json:"foreign_sats"`
		WelcomeSats int64  `json:"welcome_sats"`
	}
	if err := json.Unmarshal(profRaw, &profile); err != nil {
		return "", fmt.Errorf("decode profile: %w", err)
	}

	// Guardrail: enforce --max-sats before signing or paying postage.
	estPostage := profile.ForeignSats
	if args.Signup && profile.WelcomeSats > 0 {
		estPostage = profile.WelcomeSats
	}
	estTotal := estPostage + args.TipSats
	if m.cfg.maxSats > 0 && estTotal > m.cfg.maxSats {
		return "", fmt.Errorf("spend cap exceeded: estimated %d sats (postage %d + tip %d) > --max-sats %d",
			estTotal, estPostage, args.TipSats, m.cfg.maxSats)
	}

	recvPubBytes, err := hex.DecodeString(profile.Pubkey)
	if err != nil || len(recvPubBytes) != 33 {
		return "", errors.New("bad recipient pubkey from profile")
	}
	recvPub, err := crypto.ParsePubKey(recvPubBytes)
	if err != nil {
		return "", fmt.Errorf("parse recipient pubkey: %w", err)
	}

	payload, _ := json.Marshal(map[string]any{
		"subject": args.Subject,
		"body":    args.Body,
		"headers": map[string]string{
			"To":   recip,
			"From": s.account,
		},
	})
	var msgID [32]byte
	if _, err := rand.Read(msgID[:]); err != nil {
		return "", err
	}
	recipientHash := sha256.Sum256(recvPubBytes)
	aad := make([]byte, 64)
	copy(aad[:32], recipientHash[:])
	copy(aad[32:], msgID[:])
	ephPub, sealed, err := crypto.EncryptForRecipient(recvPub, payload, aad)
	if err != nil {
		return "", fmt.Errorf("encrypt: %w", err)
	}
	env := &envelope.Envelope{
		RecipientHash:     recipientHash,
		MsgID:             msgID,
		SenderPubkey:      crypto.PublicBytes(s.priv),
		Timestamp:         time.Now().Unix(),
		PayloadCiphertext: sealed,
		EphemeralPubkey:   ephPub,
		Signup:            args.Signup,
		NotBefore:         args.HoldUntil,
	}
	sig, err := crypto.SignEnvelope(env, s.priv)
	if err != nil {
		return "", fmt.Errorf("sign envelope: %w", err)
	}
	env.Signature = sig
	envBin, err := env.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("marshal envelope: %w", err)
	}

	sendPath := "/v1/send?to=" + url.QueryEscape(recip)
	if args.TipSats > 0 {
		sendPath += "&tip_sats=" + strconv.FormatInt(args.TipSats, 10)
	}
	resp, err := m.authedDo("POST", sendPath, "application/octet-stream", envBin)
	if err != nil {
		return "", fmt.Errorf("send: %w", err)
	}
	defer resp.Body.Close()
	respRaw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 && resp.StatusCode != 202 {
		return "", fmt.Errorf("send failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(respRaw)))
	}
	out, _ := json.Marshal(map[string]any{
		"status":         resp.StatusCode,
		"to":             recip,
		"msg_id_hex":     hex.EncodeToString(msgID[:]),
		"estimated_sats": estTotal,
		"relay_response": strings.TrimSpace(string(respRaw)),
	})
	return string(out), nil
}

func (m *mcpServer) toolStatement(rawArgs json.RawMessage) (string, error) {
	var args struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	q := url.Values{"fmt": {"json"}}
	if args.From != "" {
		q.Set("from", args.From)
	}
	if args.To != "" {
		q.Set("to", args.To)
	}
	resp, err := m.authedDo("GET", "/v1/statement?"+q.Encode(), "", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("statement failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return strings.TrimSpace(string(raw)), nil
}
