// Package config parses and validates the two YAML surfaces of a relay
// (docs/spec.md §6): relay.yaml (own node, peers, postage) and relays.yaml
// (discovery; same field structure as the future DNS-TXT record of
// CONCEPT §4.2, so DNS becomes a drop-in parser swap in M2).
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"gopkg.in/yaml.v3"
)

var (
	ErrSchema     = errors.New("config: unsupported schema version")
	ErrValidation = errors.New("config: validation failed")
)

// ---------- relay.yaml ----------

type LND struct {
	RPCHost      string `yaml:"rpc_host"`
	TLSCertPath  string `yaml:"tls_cert_path"`
	MacaroonPath string `yaml:"macaroon_path"`
	// Network (Etappe O): regtest|testnet|signet|mainnet; empty = auto-detect
	// from the macaroon path (…/chain/bitcoin/<net>/…).
	Network string `yaml:"network"`
}

type Postage struct {
	ForeignSats int64 `yaml:"foreign_sats"`
	ContactSats int64 `yaml:"contact_sats"`
	// Value-defined base postage in milli-EUR (e.g. 50 = 5 EUR-cent) converted
	// dynamically via the daily BTC/EUR rate feed. Falls back to ForeignSats
	// when 0 or when no rate is available.
	ForeignMEur int64 `yaml:"foreign_meur"`
	// Welcome postage for first contacts (envelope tag 0x0A signup);
	// 0 = default 3x foreign_sats / 3x foreign_meur (set in ParseConfig).
	WelcomeSats int64 `yaml:"welcome_sats"`
	WelcomeMEur int64 `yaml:"welcome_meur"`
	// Deprecated (E5, Porto-Reziprozität P1): parsed for old YAML compatibility
	// only — validated and enforced nowhere anymore.
	MinSats int64 `yaml:"min_sats"`
	// Enforce (Porto-Reziprozität P2, §3.2): receiver-side underpayment mode.
	// "reject" (default) discards underpaid keysends without delivery/credit
	// (sats stay unclaimed in LND, P5 refund); "log" keeps the P1 transition
	// mode (deliver + warn + unclaimed journal) — T19.
	Enforce      string `yaml:"enforce"`
	BlobMaxBytes int64  `yaml:"blob_max_bytes"`
	// Byte postage on blob upload, charged once per (account, blob).
	// Since §30.2 ('Variante 2') this field is ONLY an on/off gate (>0 =
	// on, 0 = off): the price comes from the fixed marginal tiers in
	// relaysrv.BytePortoStaffelMsat, so the value's magnitude is unused.
	BytePortoMEurPerMB int64 `yaml:"byte_porto_meur_per_mb"`
}

// MaxPostageOverrideMEur: per-account postage-override cap of 100 € (E4,
// Porto-Reziprozität). Signup triples the override → up to 300 € service
// registration fee (gewollt).
const MaxPostageOverrideMEur int64 = 100_000

type Peer struct {
	Name       string `yaml:"name"`
	URL        string `yaml:"url"`
	NodePubkey string `yaml:"node_pubkey"`
	Token      string `yaml:"token"`
}

// Retention controls the POP3-style retention (CONCEPT 16):
// GraceDays after the last first-download of ALL references, MaxDays absolute.
// -1 disables the respective branch.
type Retention struct {
	GraceDays int `yaml:"grace_days"`
	MaxDays   int `yaml:"max_days"`
}

// WebAuthn (Etappe 6, CONCEPT §21): passkey login. RPID = host of the UI
// (domain or IP), Origins = exact UI origin(s) incl. scheme+port.
type WebAuthn struct {
	RPID    string   `yaml:"rp_id"`
	RPName  string   `yaml:"rp_name"`
	Origins []string `yaml:"origins"`
}

// Drive (Etappe J1): personal persistent storage. QuotaMB = initial quota
// for new accounts, Tiers = purchasable packages (GB for sats via the byte-postage pot).
type DriveTier struct {
	GB   int64 `yaml:"gb"`
	Sats int64 `yaml:"sats"`
}

type Drive struct {
	Enabled bool        `yaml:"enabled"`
	QuotaMB int64       `yaml:"quota_mb"`
	Tiers   []DriveTier `yaml:"tiers"`
}

const DefaultDriveQuotaMB = 5120 // 5 GiB initial quota per account

// Rates (§25/§26/§22): daily-rate feed for tax stamps and byte postage,
// plus the 429 budget for anonymous key lookups. Rate: manual_eur_per_btc > 0
// wins (regtest, rate_src="manual"), else rate_url (24h cache); both
// empty = unrated.
type Rates struct {
	ManualEurPerBtc float64 `yaml:"manual_eur_per_btc"`
	RateURL         string  `yaml:"rate_url"`
	PublicRPM       int     `yaml:"public_rpm"`
}

const (
	DefaultPublicRPM = 30 // 429 budget for anonymous profile/key lookups per IP
)

// Oidc (IdP, CONCEPT §21/§29): "Sign in with lightningmail".
// Issuer empty = IdP off (endpoints 503). Clients are static (public clients,
// PKCE S256 mandatory — no secret, no DCR; shortcuts v0.1). Login runs
// through the PWA (login_page) in OIDC mode; federation proof = BIP340 sig
// of the mailbox key as bmail claim in the ID token.
type OidcClient struct {
	ID           string   `yaml:"id"`
	Name         string   `yaml:"name"`
	RedirectURIs []string `yaml:"redirect_uris"`
}

type Oidc struct {
	Issuer        string       `yaml:"issuer"`
	LoginPage     string       `yaml:"login_page"`     // absolute PWA URL
	AddressDomain string       `yaml:"address_domain"` // default: host of the issuer
	Clients       []OidcClient `yaml:"clients"`
}

type Config struct {
	Name        string    `yaml:"name"`
	ListenAddr  string    `yaml:"listen_addr"`
	DataDir     string    `yaml:"data_dir"`
	LND         LND       `yaml:"lnd"`
	Postage     Postage   `yaml:"postage"`
	Peers       []Peer    `yaml:"peers"`
	RelaySecret string    `yaml:"relay_secret"`
	Retention   Retention `yaml:"retention"`
	WebAuthn    WebAuthn  `yaml:"webauthn"`
	Drive       Drive     `yaml:"drive"`
	Rates       Rates     `yaml:"rates"`
	Oidc        Oidc      `yaml:"oidc"`
	// UIDir (Etappe O, self-hosting): directory with the built PWA assets
	// (client/app/dist). relayd then serves the web UI under /app/ —
	// self-hosters open https://<domain>/app/ and get API + UI
	// same-origin, with no CORS at all. Empty = UI is not served (hosting
	// case: there the site frontend takes over).
	UIDir string `yaml:"ui_dir"`
	// Tor (Etappe T): operational onion layer. Socks5 = local Tor SOCKS5
	// endpoint ("127.0.0.1:9050"); when set, relay-to-relay traffic prefers
	// onion URLs from peers/DNS-TXT and *.onion dialing works. Empty = off
	// (everything stays plain https, byte-for-byte the old behavior).
	Tor Tor `yaml:"tor"`
	// Admin (Etappe A): optional operator stats panel on a SECOND listener.
	// Bind to a LAN address (e.g. "192.168.177.77:8480") so the public
	// tunnel never reaches it; empty Listen = panel disabled. Login proof is
	// an `lncli signmessage` signature from NodePubkey (empty = this relay's
	// own lnd node, resolved at first use). Handlers additionally reject
	// non-private source IPs (defense in depth if someone binds 0.0.0.0).
	Admin Admin `yaml:"admin"`
}

// Admin (Etappe A): see Config.Admin.
type Admin struct {
	Listen     string `yaml:"listen"`
	NodePubkey string `yaml:"node_pubkey"`
}

// Tor (Etappe T): see above. Kept tiny on purpose — no exit, no protocol
// changes, just a SOCKS5 dial for peer calls.
type Tor struct {
	Socks5 string `yaml:"socks5"`
}

const DefaultBlobMaxBytes = 10 * 1024 * 1024 // 10 MiB (PRECODING §B)

// LoadConfigFile reads + validates relay.yaml.
func LoadConfigFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(data)
}

func ParseConfig(data []byte) (*Config, error) {
	c := &Config{}
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.Postage.BlobMaxBytes == 0 {
		c.Postage.BlobMaxBytes = DefaultBlobMaxBytes // the one explicit default
	}
	if c.Drive.QuotaMB == 0 {
		c.Drive.QuotaMB = DefaultDriveQuotaMB // must run before Validate (quota_mb > 0)
	}
	if c.LND.Network == "" {
		switch {
		case strings.Contains(c.LND.MacaroonPath, "/mainnet/"):
			c.LND.Network = "mainnet"
		case strings.Contains(c.LND.MacaroonPath, "/testnet/"):
			c.LND.Network = "testnet"
		default:
			c.LND.Network = "regtest"
		}
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Postage.WelcomeSats == 0 {
		c.Postage.WelcomeSats = c.Postage.ForeignSats * 3
	}
	if c.Retention.GraceDays == 0 {
		c.Retention.GraceDays = 7
	}
	if c.Retention.MaxDays == 0 {
		c.Retention.MaxDays = 90
	}
	if c.Rates.PublicRPM == 0 {
		c.Rates.PublicRPM = DefaultPublicRPM
	}

	return c, nil
}

func (c *Config) Validate() error {
	var errs []string
	req := func(field, v string) {
		if strings.TrimSpace(v) == "" {
			errs = append(errs, "missing required field: "+field)
		}
	}
	req("name", c.Name)
	req("listen_addr", c.ListenAddr)
	req("data_dir", c.DataDir)
	req("lnd.rpc_host", c.LND.RPCHost)
	req("lnd.tls_cert_path", c.LND.TLSCertPath)
	req("lnd.macaroon_path", c.LND.MacaroonPath)
	switch c.LND.Network {
	case "", "regtest", "testnet", "signet", "mainnet":
	default:
		errs = append(errs, "lnd.network must be one of regtest|testnet|signet|mainnet, got "+c.LND.Network)
	}

	if c.Postage.ForeignSats <= 0 {
		errs = append(errs, "postage.foreign_sats must be > 0")
	}
	// min_sats: E5 — validation removed, field deprecated/ignored.
	if c.Postage.ContactSats < 0 {
		errs = append(errs, "postage.contact_sats must be >= 0")
	}
	if c.Postage.WelcomeSats < 0 {
		errs = append(errs, "postage.welcome_sats must be >= 0")
	}
	if c.Postage.BlobMaxBytes <= 0 {
		errs = append(errs, "postage.blob_max_bytes must be > 0")
	}
	if c.Postage.BytePortoMEurPerMB < 0 {
		errs = append(errs, "postage.byte_porto_meur_per_mb must be >= 0 (0 = aus)")
	}
	switch c.Postage.Enforce {
	case "", "log", "reject":
	default:
		errs = append(errs, "postage.enforce must be one of log|reject (empty = reject), got "+c.Postage.Enforce)
	}
	if c.Rates.PublicRPM < -1 {
		errs = append(errs, "rates.public_rpm must be >= -1")
	}
	if c.Rates.ManualEurPerBtc < 0 {
		errs = append(errs, "rates.manual_eur_per_btc must be >= 0")
	}
	if c.Drive.QuotaMB <= 0 {
		errs = append(errs, "drive.quota_mb must be > 0")
	}
	for i, t := range c.Drive.Tiers {
		where := fmt.Sprintf("drive.tiers[%d]", i)
		if t.GB <= 0 {
			errs = append(errs, where+".gb must be > 0")
		}
		if t.Sats <= 0 {
			errs = append(errs, where+".sats must be > 0")
		}
	}
	if c.Oidc.Issuer != "" {
		if u, err := url.Parse(c.Oidc.Issuer); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			errs = append(errs, "oidc.issuer must be an absolute http(s) URL")
		}
		if c.Oidc.LoginPage != "" {
			if u, err := url.Parse(c.Oidc.LoginPage); err != nil || u.Host == "" {
				errs = append(errs, "oidc.login_page must be an absolute URL")
			}
		}
		seen := map[string]bool{}
		for i, cl := range c.Oidc.Clients {
			where := fmt.Sprintf("oidc.clients[%d]", i)
			if cl.ID == "" {
				errs = append(errs, where+".id is required")
			} else if seen[cl.ID] {
				errs = append(errs, where+".id duplicate: "+cl.ID)
			} else {
				seen[cl.ID] = true
			}
			if len(cl.RedirectURIs) == 0 {
				errs = append(errs, where+".redirect_uris must not be empty")
			}
			for _, u := range cl.RedirectURIs {
				if pu, err := url.Parse(u); err != nil || pu.Host == "" {
					errs = append(errs, where+".redirect_uris must be absolute URLs")
				}
			}
		}
	}

	names := map[string]bool{c.Name: true}
	for i, p := range c.Peers {
		where := fmt.Sprintf("peers[%d]", i)
		if p.Name == "" {
			errs = append(errs, where+".name is required")
		} else if names[p.Name] {
			errs = append(errs, where+".name duplicate (including own name)")
		} else {
			names[p.Name] = true
		}
		if err := validURL(p.URL); err != nil {
			errs = append(errs, where+".url: "+err.Error())
		}
		if err := validPubkeyHex(p.NodePubkey); err != nil {
			errs = append(errs, where+".node_pubkey: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %s", ErrValidation, strings.Join(errs, "; "))
	}
	return nil
}

// ---------- relays.yaml (discovery) ----------

type RelayRecord struct {
	Domain string `yaml:"domain"`
	Relay  string `yaml:"relay"`
	Onion  string `yaml:"onion"`
	Node   string `yaml:"node"`
	Policy string `yaml:"policy"`
	Key    string `yaml:"key"`
}

type Discovery struct {
	Schema  string        `yaml:"schema"`
	Records []RelayRecord `yaml:"records"`
}

// DiscoverySchema mirrors the TXT version tag (v=bmail1, CONCEPT §4.2).
const DiscoverySchema = "bmail1"

func LoadDiscoveryFile(path string) (*Discovery, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseDiscovery(data)
}

func ParseDiscovery(data []byte) (*Discovery, error) {
	d := &Discovery{}
	if err := yaml.Unmarshal(data, d); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return d, nil
}

// Lookup resolves a bmail address domain to its relay record.
func (d *Discovery) Lookup(domain string) (*RelayRecord, error) {
	domain = strings.ToLower(domain)
	for i := range d.Records {
		if d.Records[i].Domain == domain {
			return &d.Records[i], nil
		}
	}
	return nil, fmt.Errorf("config: no relay record for domain %q", domain)
}

func (d *Discovery) Validate() error {
	var errs []string
	if d.Schema != DiscoverySchema {
		errs = append(errs, fmt.Sprintf("schema must be %q, got %q", DiscoverySchema, d.Schema))
	}
	if len(d.Records) == 0 {
		errs = append(errs, "records must contain at least one entry")
	}
	seen := map[string]bool{}
	for i, r := range d.Records {
		where := fmt.Sprintf("records[%d]", i)
		if r.Domain == "" || strings.ToLower(r.Domain) != r.Domain {
			errs = append(errs, where+".domain required and lowercase")
		} else if seen[r.Domain] {
			errs = append(errs, where+".domain duplicate: "+r.Domain)
		} else {
			seen[r.Domain] = true
		}
		if err := validURL(r.Relay); err != nil {
			errs = append(errs, where+".relay: "+err.Error())
		}
		if err := validPubkeyHex(r.Node); err != nil {
			errs = append(errs, where+".node: "+err.Error())
		}
		if r.Policy != "" {
			if err := validURL(r.Policy); err != nil {
				errs = append(errs, where+".policy: "+err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %s", ErrValidation, strings.Join(errs, "; "))
	}
	return nil
}

// ---------- shared validators ----------

func validURL(s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("url is required")
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("unparseable url: %v", err)
	}
	host := u.Hostname()
	// Etappe T: a .onion peer is only reachable through the configured
	// SOCKS5 dialer and can never name a LAN address, so plain http is fine
	// behind the hidden service (relayd itself speaks http, TLS terminates
	// at the operator's edge like it does for https relays).
	if strings.HasSuffix(host, ".onion") {
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("onion url must be http(s), got %q", u.Scheme)
		}
		if !ValidOnionHost(host) {
			return fmt.Errorf("malformed onion host %q", host)
		}
		return nil
	}
	switch u.Scheme {
	case "https":
	case "http":
		// shortcut: http only for local dev (docker regtest); tighten to
		// https-only when relayd serves real traffic (Etappe 3/mTLS).
		if host != "localhost" && !strings.HasPrefix(host, "127.") && host != "::1" {
			return fmt.Errorf("http url only allowed for localhost, got %q", host)
		}
	default:
		return fmt.Errorf("url scheme must be https (or http on localhost), got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("url has no host")
	}
	return nil
}

func validPubkeyHex(s string) error {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return fmt.Errorf("not hex: %v", err)
	}
	if len(raw) != 33 {
		return fmt.Errorf("must be 33 bytes compressed, got %d", len(raw))
	}
	if _, err := btcec.ParsePubKey(raw); err != nil {
		return fmt.Errorf("not a valid secp256k1 compressed pubkey: %v", err)
	}
	return nil
}
