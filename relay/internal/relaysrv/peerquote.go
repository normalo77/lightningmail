// Porto-Reziprozität P2 (§3.3/§3.4): sender-side quote-before-send. The
// RECEIVER is price-authoritative (FX-Hoheit): handleSend/TickSpool ask the
// target relay's existing /v1/profile endpoint (?from=&signup=) and pay its
// required_sats. E3 differentiation: HTTP 404 or a profile without the
// required_sats extension (Alt-Relay) → fallback to foreign/welcome_sats
// (altes Verhalten); timeout/5xx/network error → errPeerQuoteDown → the
// letter is spooled with a conservative reserve, never blind-sent.
package relaysrv

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// peerQuote is the receiver-authoritative price for one letter.
// Invariant (P1-I01): Required ≥ RequiredBase; RequiredBase is the 1× basis
// (signup=false) and the ONLY value that may enter the reciprocity memory —
// the surcharge (welcome advance / tip) is Required-RequiredBase resp. the
// voluntary tip and stays out (E2).
type peerQuote struct {
	Required     int64
	RequiredBase int64
	Fallback     bool // Alt-Relay: priced from foreign/welcome_sats, not required_sats
}

// errPeerQuoteDown: target relay not quotable right now (timeout/5xx/network)
// → caller must spool and retry with a fresh quote (§3.4 step 4).
var errPeerQuoteDown = errors.New("peer quote unavailable")

// jsonInt reads a JSON number field (float64 after decoding); ok=false when
// the field is absent or not a non-negative number.
func jsonInt(m map[string]any, key string) (int64, bool) {
	v, ok := m[key].(float64)
	if !ok || v < 0 {
		return 0, false
	}
	return int64(v), true
}

// addrLocalPart strips the @domain from a routing hint ("bob@beta" → "bob").
func addrLocalPart(recipient string) string {
	if i := strings.Index(recipient, "@"); i >= 0 {
		return recipient[:i]
	}
	return recipient
}

// fetchPeerQuote GETs {relayURL}/v1/profile/{addr}?from=<sender pubkey hex>
// [&signup=1] on the PeerHTTP transport (5 s clearnet / 30 s onion exactly
// like the profile proxy; X-Relay-Secret bypasses the target's 429 budget,
// F-06). secret may be empty (DNS-discovered relays).
func (s *Server) fetchPeerQuote(ctx context.Context, relayURL, secret, addr, fromPubHex string, signup bool) (peerQuote, error) {
	if relayURL == "" || addr == "" {
		return peerQuote{}, errPeerQuoteDown
	}
	to := 5 * time.Second
	if isOnionURL(relayURL) {
		to = 30 * time.Second // cold onion circuits: handshake > 5s
	}
	target := strings.TrimSuffix(relayURL, "/") + "/v1/profile/" + addr + "?from=" + fromPubHex
	if signup {
		target += "&signup=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return peerQuote{}, errPeerQuoteDown
	}
	if secret != "" {
		req.Header.Set("X-Relay-Secret", secret)
	}
	resp, err := s.cfg.PeerHTTP(to).Do(req)
	if err != nil {
		return peerQuote{}, errPeerQuoteDown
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var body map[string]any
	_ = json.Unmarshal(raw, &body)

	if resp.StatusCode == http.StatusOK {
		if req64, ok := jsonInt(body, "required_sats"); ok {
			// P2 quote (extended relay). required_base_sats missing → P1 peer:
			// approximate the 1× basis (non-signup: required itself; signup:
			// foreign_sats) — the total guard below keeps the payment ≥ required.
			base, ok := jsonInt(body, "required_base_sats")
			if !ok {
				if base, ok = jsonInt(body, "foreign_sats"); !ok || !signup {
					base = req64
				}
			}
			if base > req64 {
				base = req64 // defensive: base can never exceed the requirement
			}
			return peerQuote{Required: req64, RequiredBase: base}, nil
		}
	} else if resp.StatusCode != http.StatusNotFound {
		// 5xx/429/401/400…: transient or misconfigured — spool, never blind-send.
		return peerQuote{}, errPeerQuoteDown
	}
	// E3: HTTP 404 or a 200 without required_sats → Alt-Relay without the P1
	// extension. Fallback to its advertised foreign/welcome_sats (old behavior,
	// documented burn risk in the transition phase); own config when the body
	// carries no prices at all (bare 404).
	foreign, welcome := s.effectivePostageSats()
	if v, ok := jsonInt(body, "foreign_sats"); ok && v > 0 {
		foreign = v
	}
	if v, ok := jsonInt(body, "welcome_sats"); ok && v > 0 {
		welcome = v
	}
	q := peerQuote{Required: foreign, RequiredBase: foreign, Fallback: true}
	if signup {
		q.Required = welcome
	}
	return q, nil
}

// peerRelayFor resolves a routing hint ("bob@beta") to the target relay's
// HTTP URL + its X-Relay-Secret (configured peers only; DNS relays have no
// shared secret). Empty URL = not resolvable → caller keeps its reserve.
func (s *Server) peerRelayFor(ctx context.Context, recipient string) (string, string) {
	if i := strings.Index(recipient, "@"); i >= 0 {
		domain := recipient[i+1:]
		if p := s.lookupPeer(domain); p != nil {
			return p.URL, p.Token
		}
		if u, _, err := s.resolveDomainRelay(ctx, domain); err == nil {
			return u, ""
		}
		return "", ""
	}
	if len(s.cfg.Peers) > 0 {
		return s.cfg.Peers[0].URL, s.cfg.Peers[0].Token
	}
	return "", ""
}

// surchargeOf: one surcharge mechanism, two names (E2) — the signup welcome
// advance (required-base delta, receiver-authoritative, NOT tip-capped: it is
// a service-registration fee) or the voluntary tip (capped in handleSend).
func surchargeOf(q peerQuote, tipSats int64) int64 {
	sur := tipSats
	if d := q.Required - q.RequiredBase; d > sur {
		sur = d
	}
	return sur
}

// totalOf: sats to keysend = base + surcharge, guarded so the receiver's
// requirement is always met (P1 peers without required_base_sats).
// Invariant: total-surcharge == RequiredBase == the reciprocity memory value.
func totalOf(q peerQuote, tipSats int64) (base, surcharge, total int64) {
	base, surcharge = q.RequiredBase, surchargeOf(q, tipSats)
	total = base + surcharge
	if total < q.Required {
		surcharge += q.Required - total
		total = q.Required
	}
	return
}
