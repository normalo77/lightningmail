// Key and postage lookup (GET /v1/profile/{addr}, spec §7) with a 429 budget
// for anonymous calls. No public address book, no profile cards —
// the target relay only returns pubkey and postage price for sending mail.
package relaysrv

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/postage"
)

// --- 429 budget for anonymous profile lookups (slow down the existence oracle) ---

type lbEntry struct {
	tokens float64
	last   time.Time
}

// shortcut: in-memory + CF-Connecting-IP is spoofable on a LAN — fine for
// a 429 budget; hard auth comes with mTLS/onion (Etappe 5).
type pubLimit struct {
	mu  sync.Mutex
	b   map[string]*lbEntry
	rpm float64
}

func newPubLimit(rpm int) *pubLimit {
	return &pubLimit{b: map[string]*lbEntry{}, rpm: float64(rpm)}
}

func (pl *pubLimit) allow(key string) bool {
	if pl == nil || pl.rpm <= 0 {
		return true
	}
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if len(pl.b) > 10000 { // sweep against IP junk
		cut := time.Now().Add(-time.Hour)
		for k, e := range pl.b {
			if e.last.Before(cut) {
				delete(pl.b, k)
			}
		}
	}
	t := time.Now()
	e := pl.b[key]
	if e == nil {
		e = &lbEntry{tokens: pl.rpm, last: t}
		pl.b[key] = e
	}
	e.tokens += t.Sub(e.last).Minutes() * pl.rpm
	if e.tokens > pl.rpm {
		e.tokens = pl.rpm
	}
	e.last = t
	if e.tokens < 1 {
		return false
	}
	e.tokens--
	return true
}

func clientIP(r *http.Request) string {
	// Behind the Cloudflare tunnel RemoteAddr is always 127.0.0.1.
	if ip := r.Header.Get("CF-Connecting-IP"); ip != "" {
		return ip
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) optAccount(r *http.Request) string {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		return ""
	}
	acct, err := s.ledger.LookupToken(tok)
	if err != nil {
		return ""
	}
	return acct
}

// curOK — §26: endpoints take ?cur=; currently only btc, no mixed paths.
func curOK(w http.ResponseWriter, r *http.Request) bool {
	if cur := r.URL.Query().Get("cur"); cur != "" && cur != "btc" {
		http.Error(w, `{"error":"unsupported currency (btc only)"}`, 400)
		return false
	}
	return true
}

// --- GET /v1/profile/{addr} ---

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	addr := strings.TrimPrefix(r.URL.Path, "/v1/profile/")
	domain := ""
	if i := strings.Index(addr, "@"); i >= 0 {
		domain = strings.ToLower(addr[i+1:]) // §4.2: domain → relay discovery
		addr = addr[:i]
	}
	if addr == "" || strings.Contains(addr, "/") {
		http.Error(w, `{"error":"address required"}`, 400)
		return
	}
	acct, err := s.ledger.GetAccount(addr)
	// Any non-own domain must be resolved remotely so misspelled domains never
	// masquerade as a local account with the same local-part.
	explicitRemote := domain != "" && !s.isOwnDomain(domain)
	if err != nil || explicitRemote {
		// When not found locally (or a foreign domain is addressed) and no
		// peer loop (X-Relay-Hop): query the target relay via DNS/peer discovery
		// (federation lookup §4.2), so a user on relay A can also write to
		// accounts on relay B. Fallback: all peers in order.
		if r.Header.Get("X-Relay-Hop") == "" {
			fetch := func(relayURL, relayName, secret string) bool {
				if relayURL == "" {
					return false
				}
				to := 5 * time.Second
				if isOnionURL(relayURL) {
					to = 30 * time.Second // cold onion circuits: handshake > 5s
				}
				cl := s.cfg.PeerHTTP(to)
				target := strings.TrimSuffix(relayURL, "/") + "/v1/profile/" + addr
				if r.URL.RawQuery != "" {
					target += "?" + r.URL.RawQuery // forward from=/signup= so the TARGET relay computes the quote (P1)
				}
				req, err2 := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
				if err2 != nil {
					log.Printf("profile-loop: request building failed for %s: %v", relayURL, err2)
					return false
				}
				req.Header.Set("X-Relay-Hop", "1")
				// P2-I03 (F-06): forward configured peer secret so Tor-proxied
				// profile lookups bypass the shared 127.0.0.1 30-RPM bucket.
				if secret != "" {
					req.Header.Set("X-Relay-Secret", secret)
				}
				pr, err2 := cl.Do(req)
				if err2 != nil {
					log.Printf("profile-loop: dial %s: %v", relayURL, err2)
					return false
				}
				defer pr.Body.Close()
				if pr.StatusCode != 200 {
					return false
				}
				var pbody map[string]any
				if err2 := json.NewDecoder(pr.Body).Decode(&pbody); err2 != nil || pbody["pubkey"] == nil {
					return false
				}
				pbody["relay"] = relayName
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(pbody)
				return true
			}
			if domain != "" {
				secret := ""
				if p := s.lookupPeer(domain); p != nil {
					secret = p.Token
				}
				if relayURL, _, err2 := s.resolveDomainRelay(r.Context(), domain); err2 == nil && fetch(relayURL, domain, secret) {
					return
				}
			}
			if err != nil && domain == "" {
				for _, peer := range s.cfg.Peers {
					if fetch(peer.URL, peer.Name, peer.Token) {
						return
					}
				}
			}
		}
		http.Error(w, `{"error":"not found"}`, 404)
		return
	}
	// E1: the quote is public (like LUD-16); authenticated peer relays
	// (X-Relay-Secret) bypass the 429 budget — Tor peers share the
	// 127.0.0.1 bucket, so price discovery must not starve them (F-06).
	peerAuth := s.cfg.RelaySecret != "" && r.Header.Get("X-Relay-Secret") == s.cfg.RelaySecret
	if s.optAccount(r) == "" && !peerAuth && !s.pubLim.allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, `{"error":"rate limit exceeded"}`, 429)
		return
	}
	foreignSats, welcomeSats := s.effectivePostageSats()
	// P1 quote (plan v3.1 §3.3): receiver-side base price for a letter
	// ?from=<sender> (pubkey hex or address; unknown/absent → stranger
	// default) with ?signup=1 for the service-registration advance (3×).
	// required_sats matches the ingest enforcement formula exactly.
	signup := r.URL.Query().Get("signup") == "1"
	var lastPaidMsat int64
	if from := strings.TrimSpace(r.URL.Query().Get("from")); from != "" {
		if ph, ok := s.peerHashOf(from); ok {
			if ms, found, err := s.ledger.GetPeerPostage(acct.ID, ph); err == nil && found {
				lastPaidMsat = ms
			}
		}
	}
	requiredSats, basis := postage.RequiredSats(s.cfg, s.rateFeed, acct.PostageMEur, lastPaidMsat, signup)
	// P2 (P1-I01 guard): required_base_sats = the 1× basis (signup=false) so a
	// sender can split surcharge = required - base without double-counting the
	// 3× advance and without a second roundtrip. lastPaid == base exactly.
	requiredBaseSats, _ := postage.RequiredSats(s.cfg, s.rateFeed, acct.PostageMEur, lastPaidMsat, false)
	resp := map[string]any{
		"address":            acct.Name,
		"pubkey":             hex.EncodeToString(acct.MailboxPubkey),
		"foreign_sats":       foreignSats,
		"welcome_sats":       welcomeSats,
		"required_sats":      requiredSats,
		"required_base_sats": requiredBaseSats,
		"basis":              basis,
		"override_meur":      acct.PostageMEur,
	}
	// P1-I02 (§3.3): expose the receiver's BTC/EUR rate so clients can display
	// the EUR equivalent of required_sats without guessing FX.
	if s.rateFeed != nil {
		if rate, ok := s.rateFeed.Current(); ok && rate.MEurPerBtc > 0 {
			resp["rate_meur_per_btc"] = rate.MEurPerBtc
		}
	}
	json.NewEncoder(w).Encode(resp)
}

// peerHashOf resolves the ?from= parameter to a client-pubkey hash
// (recipient_hash): 33-byte hex → sha256 (works relay-agnostically), else a
// local account name. Foreign domains can't be resolved here → not ok →
// stranger default pricing.
func (s *Server) peerHashOf(from string) ([32]byte, bool) {
	if b, err := hex.DecodeString(from); err == nil && len(b) == 33 {
		return sha256.Sum256(b), true
	}
	name := from
	if i := strings.Index(name, "@"); i >= 0 {
		if !s.isOwnDomain(strings.ToLower(name[i+1:])) {
			return [32]byte{}, false
		}
		name = name[:i]
	}
	if a, err := s.ledger.GetAccount(name); err == nil {
		return a.RecipientHash, true
	}
	return [32]byte{}, false
}

// isOwnDomain reports whether domain addresses this relay itself (by internal
// relay name or public WebAuthn RPID domain, e.g. lightningmail.app).
func (s *Server) isOwnDomain(domain string) bool {
	if domain == "" {
		return false
	}
	if strings.EqualFold(domain, s.cfg.Name) {
		return true
	}
	if s.cfg.WebAuthn.RPID != "" && strings.EqualFold(domain, s.cfg.WebAuthn.RPID) {
		return true
	}
	return false
}

// --- GET/POST /v1/settings/postage (P3 §3.6, auth) ---

func (s *Server) handleSettingsPostage(w http.ResponseWriter, r *http.Request) {
	account := r.Header.Get("X-Bmail-Account")
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		acct, err := s.ledger.GetAccount(account)
		if err != nil {
			http.Error(w, `{"error":"account not found"}`, 404)
			return
		}
		s.writePostageSetting(w, acct.PostageMEur)
	case http.MethodPost:
		var body struct {
			PostageMEur *int64 `json:"postage_meur"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil || body.PostageMEur == nil {
			http.Error(w, `{"error":"postage_meur required"}`, 400)
			return
		}
		meur := *body.PostageMEur
		if meur < 0 || meur > config.MaxPostageOverrideMEur {
			http.Error(w, fmt.Sprintf(`{"error":"postage_meur must be 0..%d (max 100 EUR)"}`, config.MaxPostageOverrideMEur), 400)
			return
		}
		if err := s.ledger.SetPostageOverride(account, meur); err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"postage override: %v"}`, err), 500)
			return
		}
		s.writePostageSetting(w, meur)
	default:
		http.Error(w, `{"error":"method not allowed"}`, 405)
	}
}

func (s *Server) writePostageSetting(w http.ResponseWriter, meur int64) {
	reqSats, basis := postage.RequiredSats(s.cfg, s.rateFeed, meur, 0, false)
	resp := map[string]any{
		"postage_meur":  meur,
		"max_meur":      config.MaxPostageOverrideMEur,
		"required_sats": reqSats,
		"basis":         basis,
	}
	if s.rateFeed != nil {
		if rate, ok := s.rateFeed.Current(); ok && rate.MEurPerBtc > 0 {
			resp["rate_meur_per_btc"] = rate.MEurPerBtc
		}
	}
	json.NewEncoder(w).Encode(resp)
}
