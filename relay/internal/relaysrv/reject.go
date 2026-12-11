// Porto-Reziprozität P2 (§3.2): the receiver relay discards underpaid
// keysends (no delivery, no credit — sats stay unclaimed, P5 refund) and
// reports the msg_id back to its peers so the SENDER's relay can surface
// 'rejected-underpaid' in the user's outbox. Same relay-auth pattern as
// relayReceipt/relayBlob (X-Relay-Secret).
package relaysrv

import (
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
)

// --- POST /v1/relay/reject (X-Relay-Secret) ---
func (s *Server) relayReject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	if s.cfg.RelaySecret == "" || r.Header.Get("X-Relay-Secret") != s.cfg.RelaySecret {
		http.Error(w, `{"error":"relay auth"}`, 401)
		return
	}
	var req struct {
		MsgID        string `json:"msg_id"`
		PaidSats     int64  `json:"paid_sats"`
		RequiredSats int64  `json:"required_sats"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"bad request"}`, 400)
		return
	}
	if _, err := hex.DecodeString(req.MsgID); err != nil || len(req.MsgID) != 64 {
		http.Error(w, `{"error":"msg_id must be 32-byte hex"}`, 400)
		return
	}
	marked, err := s.ledger.SpoolMarkRejected(req.MsgID)
	if err != nil {
		log.Printf("relay-reject: %s: %v", shortHex(req.MsgID, 16), err)
		http.Error(w, `{"error":"internal"}`, 500)
		return
	}
	if marked {
		log.Printf("relay-reject: %s als rejected-underpaid markiert (paid=%d required=%d sats)",
			shortHex(req.MsgID, 16), req.PaidSats, req.RequiredSats)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"marked": marked})
}
