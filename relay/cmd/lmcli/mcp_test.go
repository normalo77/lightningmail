package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lightningmail/lm1/crypto"
)

func TestMCPServerRoundtripAndGuardrails(t *testing.T) {
	priv, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PubKey().SerializeCompressed())
	pemBytes, err := crypto.PrivatePEM(priv)
	if err != nil {
		t.Fatalf("pem: %v", err)
	}
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "agent.key")
	if err := os.WriteFile(keyPath, pemBytes, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	var storedEnv []byte
	var lastProfilePath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/auth":
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok-test", "address": "agent"})
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/profile/"):
			lastProfilePath = r.URL.Path
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address":      "agent@relay-a.example",
				"pubkey":       pubHex,
				"foreign_sats": 10,
				"welcome_sats": 30,
			})
		case r.Method == "GET" && r.URL.Path == "/v1/balance":
			_ = json.NewEncoder(w).Encode(map[string]any{"balance_msat": 10000000, "currency": "btc"})
		case r.Method == "POST" && r.URL.Path == "/v1/send":
			storedEnv, _ = io.ReadAll(r.Body)
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"status":"accepted"}`))
		case r.Method == "GET" && r.URL.Path == "/v1/inbox":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"messages": []map[string]any{{
					"seq":           1,
					"received_at":   1700000000,
					"received_sats": 10,
					"envelope_b64":  base64.StdEncoding.EncodeToString(storedEnv),
				}},
			})
		case r.Method == "GET" && r.URL.Path == "/v1/statement":
			_ = json.NewEncoder(w).Encode(map[string]any{"entries": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	runRPC := func(srv *mcpServer, lines ...string) []rpcResponse {
		in := strings.NewReader(strings.Join(lines, "\n") + "\n")
		var out bytes.Buffer
		if err := srv.serve(in, &out); err != nil {
			t.Fatalf("serve: %v", err)
		}
		var resps []rpcResponse
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if line == "" {
				continue
			}
			var r rpcResponse
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("unmarshal rpc resp %q: %v", line, err)
			}
			resps = append(resps, r)
		}
		return resps
	}

	srv := &mcpServer{cfg: mcpConfig{
		home:    tmpDir,
		relay:   ts.URL,
		account: "agent",
		maxSats: 50,
	}}

	resps := runRPC(srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lm_balance","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lm_send","arguments":{"to":"agent@relay-a.example","subject":"Hi AI","body":"Secret payload"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"lm_inbox","arguments":{"limit":5}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"lm_send","arguments":{"to":"agent@relay-a.example","subject":"Too expensive","body":"Nope","tip_sats":100}}}`,
	)
	if len(resps) != 6 {
		t.Fatalf("expected 6 responses (notification ignored), got %d", len(resps))
	}
	if lastProfilePath != "/v1/profile/agent@relay-a.example" {
		t.Fatalf("expected federated @domain preserved in profile lookup, got %q", lastProfilePath)
	}

	// Verify decrypted inbox contains the subject and body we just encrypted & sent.
	inboxJSON, _ := json.Marshal(resps[4].Result)
	if !strings.Contains(string(inboxJSON), "Hi AI") || !strings.Contains(string(inboxJSON), "Secret payload") {
		t.Fatalf("expected decrypted mail in inbox response, got: %s", inboxJSON)
	}

	// Verify --max-sats blocked the 110-sat message.
	capJSON, _ := json.Marshal(resps[5].Result)
	if !strings.Contains(string(capJSON), "spend cap exceeded") || !strings.Contains(string(capJSON), `"isError":true`) {
		t.Fatalf("expected spend cap error, got: %s", capJSON)
	}

	// Verify --read-only blocks lm_send.
	roSrv := &mcpServer{cfg: mcpConfig{home: tmpDir, relay: ts.URL, account: "agent", readOnly: true}}
	roResps := runRPC(roSrv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lm_send","arguments":{"to":"agent","subject":"x","body":"y"}}}`)
	roJSON, _ := json.Marshal(roResps[0].Result)
	if !strings.Contains(string(roJSON), "read-only") {
		t.Fatalf("expected read-only error, got: %s", roJSON)
	}
}
