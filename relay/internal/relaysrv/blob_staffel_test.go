// §30.2 byte-postage tiers at the handler: a fresh 10 MiB blob charges
// exactly 54 sats (54,000 msat) as kind='fee' ref='blob:<sha>' with the
// daily-rate stamp; re-upload (dedup) charges 0; <=1 MiB stays free even
// for a broke account; /health exposes the tier parameters.
package relaysrv

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/ledger"
	"github.com/lightningmail/relay/internal/postage"
	"github.com/lightningmail/relay/internal/rates"
)

const staffelYAML = `
name: relaytest
listen_addr: 127.0.0.1:0
data_dir: %s
lnd:
  rpc_host: 127.0.0.1:1
  tls_cert_path: /nonexistent
  macaroon_path: /nonexistent
postage:
  foreign_sats: 10
  min_sats: 1
  byte_porto_meur_per_mb: 10
  blob_max_bytes: 20971520
`

func TestBlobUploadStaffelFee(t *testing.T) {
	cfg, err := config.ParseConfig([]byte(strings.Replace(staffelYAML, "%s", t.TempDir(), 1)))
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	for _, name := range []string{"alice", "bob"} {
		priv, _ := crypto.GenerateKeyPair()
		pub := crypto.PublicBytes(priv)
		if _, err := l.CreateAccount(name, pub[:], 100*1024*1024); err != nil {
			t.Fatal(err)
		}
		if err := l.StoreToken("tok-"+name, name); err != nil {
			t.Fatal(err)
		}
	}
	// alice: 1,000,000 msat start credit; bob stays broke (free-tier probe)
	if err := l.ApplyDeltaMeta("alice", 1_000_000, ledger.KindTopup, "test-fund", "btc", nil); err != nil {
		t.Fatal(err)
	}
	// 50,000 EUR/BTC → MEurPerBtc = 5e7 → tier 1 = 6,000 msat/MiB
	srv := New(cfg, l, nil, postage.New(cfg, nil), rates.NewFeed("", 50_000))
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)

	blob := make([]byte, 10*1024*1024)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(blob)
	hexSha := hex.EncodeToString(h[:])

	code, body := driveReq(t, "POST", ts.URL+"/v1/blob", "tok-alice", string(blob))
	if code != 200 {
		t.Fatalf("upload: %d %s", code, body)
	}
	var up struct {
		Sha         string `json:"sha256_hex"`
		ChargedMsat int64  `json:"charged_msat"`
	}
	if err := json.Unmarshal(body, &up); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if up.Sha != hexSha {
		t.Fatalf("sha: %s, want %s", up.Sha, hexSha)
	}
	if up.ChargedMsat != 54_000 {
		t.Fatalf("10 MiB charged_msat = %d, want 54000 (54 sats)", up.ChargedMsat)
	}
	acct, err := l.GetAccount("alice")
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(1_000_000 - 54_000); acct.BalanceMsat != want {
		t.Fatalf("balance = %d, want %d", acct.BalanceMsat, want)
	}
	// booked as kind='fee', ref='blob:<sha>', stamped with the daily rate
	rows, _, err := l.StatementChain("alice", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range rows {
		if r.Ref == "blob:"+hexSha {
			found = true
			if r.Kind != "fee" || r.DeltaMsat != -54_000 {
				t.Fatalf("fee row: kind=%s delta=%d, want fee/-54000", r.Kind, r.DeltaMsat)
			}
			if r.RateMEur == nil || *r.RateMEur != 50_000_000 {
				t.Fatalf("fee row rate stamp: %v, want 5e7", r.RateMEur)
			}
		}
	}
	if !found {
		t.Fatalf("no txlog row ref=blob:%s…", hexSha[:12])
	}

	// dedup: same blob again → charged 0, balance unchanged
	code, body = driveReq(t, "POST", ts.URL+"/v1/blob", "tok-alice", string(blob))
	if code != 200 {
		t.Fatalf("re-upload: %d %s", code, body)
	}
	if err := json.Unmarshal(body, &up); err != nil {
		t.Fatal(err)
	}
	if up.ChargedMsat != 0 {
		t.Fatalf("dedup charged_msat = %d, want 0", up.ChargedMsat)
	}
	if acct2, _ := l.GetAccount("alice"); acct2.BalanceMsat != acct.BalanceMsat {
		t.Fatalf("dedup changed balance: %d → %d", acct.BalanceMsat, acct2.BalanceMsat)
	}

	// free tier: broke account uploads 0.5 MiB → 200, charged 0 (no 402)
	small := make([]byte, 512*1024)
	if _, err := rand.Read(small); err != nil {
		t.Fatal(err)
	}
	code, body = driveReq(t, "POST", ts.URL+"/v1/blob", "tok-bob", string(small))
	if code != 200 {
		t.Fatalf("free-tier upload: %d %s", code, body)
	}
	if err := json.Unmarshal(body, &up); err != nil {
		t.Fatal(err)
	}
	if up.ChargedMsat != 0 {
		t.Fatalf("free tier charged_msat = %d, want 0", up.ChargedMsat)
	}

	// /health exposes the tier parameters for client estimates
	code, body = driveReq(t, "GET", ts.URL+"/health", "", nil)
	if code != 200 {
		t.Fatalf("health: %d", code)
	}
	var health struct {
		Flat    int64 `json:"byte_porto_meur_per_mb"`
		Staffel *struct {
			FreeMB int64 `json:"free_mb"`
			Tiers  []struct {
				UpToMB int64 `json:"up_to_mb"`
				MEurMB int64 `json:"meur_per_mb"`
			} `json:"tiers"`
		} `json:"byte_porto_staffel"`
	}
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("health decode: %v (%s)", err, body)
	}
	if health.Flat != 10 || health.Staffel == nil || health.Staffel.FreeMB != 1 ||
		len(health.Staffel.Tiers) != 2 || health.Staffel.Tiers[0].UpToMB != 100 ||
		health.Staffel.Tiers[0].MEurMB != 3 || health.Staffel.Tiers[1].UpToMB != 1000 ||
		health.Staffel.Tiers[1].MEurMB != 1 {
		t.Fatalf("health staffel: %s", body)
	}
}
