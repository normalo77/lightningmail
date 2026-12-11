// §30.2 manifest-based total byte-postage + POST /v1/porto/quote.
// Acceptance numbers at rate 50,000 EUR/BTC (MEurPerBtc = 5e7):
// 100 MiB → 594,000 msat (594 sats) charged ONCE at the manifest upload,
// slices (<=1 MiB) stay free; 1000 MiB → 2,394,000 msat; a size lie or a
// missing/foreign chunk → 400 without any booking; quote is read-only.
package relaysrv

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/ledger"
	"github.com/lightningmail/relay/internal/postage"
	"github.com/lightningmail/relay/internal/rates"
	"net/http/httptest"
)

const MiB = int64(1024 * 1024)

// setupPorto: staffelYAML-based server (rate 50k → 6,000 msat/MiB tier 1)
// with roomy quota so 100 MiB chunk tests don't hit CheckQuota.
func setupPorto(t *testing.T) (*ledger.Ledger, *httptest.Server, string) {
	t.Helper()
	dataDir := t.TempDir()
	cfg, err := config.ParseConfig([]byte(strings.Replace(staffelYAML, "%s", dataDir, 1)))
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	for _, name := range []string{"carol", "dave", "eve"} {
		priv, _ := crypto.GenerateKeyPair()
		pub := crypto.PublicBytes(priv)
		if _, err := l.CreateAccount(name, pub[:], 2*1024*MiB); err != nil {
			t.Fatal(err)
		}
		if err := l.StoreToken("tok-"+name, name); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"carol", "dave"} {
		if err := l.ApplyDeltaMeta(name, 10_000_000, ledger.KindTopup, "test-fund", "btc", nil); err != nil {
			t.Fatal(err)
		}
	} // eve stays broke (402 probe)
	srv := New(cfg, l, nil, postage.New(cfg, nil), rates.NewFeed("", 50_000))
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	return l, ts, dataDir
}

// uploadChunk posts raw bytes and asserts a 200; returns sha + charged_msat.
func uploadChunk(t *testing.T, url, tok string, data []byte) (string, int64) {
	t.Helper()
	code, body := driveReq(t, "POST", url+"/v1/blob", tok, string(data))
	if code != 200 {
		t.Fatalf("chunk upload: %d %s", code, body)
	}
	var up struct {
		Sha     string `json:"sha256_hex"`
		Charged int64  `json:"charged_msat"`
	}
	if err := json.Unmarshal(body, &up); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	return up.Sha, up.Charged
}

func manifestJSON(t *testing.T, size int64, chunks []string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"v": 1, "size": size, "chunks": chunks})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func balance(t *testing.T, l *ledger.Ledger, name string) int64 {
	t.Helper()
	a, err := l.GetAccount(name)
	if err != nil {
		t.Fatal(err)
	}
	return a.BalanceMsat
}

func TestParseChunkManifestSharedUnit(t *testing.T) {
	h1 := strings.Repeat("a", 64)
	// Float integer size (104857600.0) -> accepted, size = 100 MiB
	man, err := ParseChunkManifest([]byte(fmt.Sprintf(`{"v":1,"size":104857600.0,"chunks":["%s"]}`, h1)))
	if err != nil || man.Size != 100*MiB || len(man.Chunks) != 1 {
		t.Fatalf("float integer size 104857600.0 rejected: size=%d err=%v", man.Size, err)
	}
	// Scientific integer size (1.048576e8) -> accepted, size = 100 MiB
	man, err = ParseChunkManifest([]byte(fmt.Sprintf(`{"v":1,"size":1.048576e8,"chunks":["%s"]}`, h1)))
	if err != nil || man.Size != 100*MiB {
		t.Fatalf("scientific integer size rejected: size=%d err=%v", man.Size, err)
	}
	// Case-collision {"v":1,...,"V":2} -> reads exact lowercase "v":1, accepted
	man, err = ParseChunkManifest([]byte(fmt.Sprintf(`{"v":1,"size":104857600,"chunks":["%s"],"V":2,"Size":-1,"Chunks":[]}`, h1)))
	if err != nil || man.Size != 100*MiB || len(man.Chunks) != 1 {
		t.Fatalf("case-collision manifest rejected: size=%d err=%v", man.Size, err)
	}
	// Non-integer float size (1.5) -> rejected (not ErrNotManifest)
	if _, err := ParseChunkManifest([]byte(fmt.Sprintf(`{"v":1,"size":1.5,"chunks":["%s"]}`, h1))); err == nil || errors.Is(err, ErrNotManifest) {
		t.Fatalf("fractional size 1.5 must be rejected as invalid manifest, got %v", err)
	}
	// v:2 -> rejected as invalid manifest (not ErrNotManifest)
	if _, err := ParseChunkManifest([]byte(fmt.Sprintf(`{"v":2,"size":1048576,"chunks":["%s"]}`, h1))); err == nil || errors.Is(err, ErrNotManifest) {
		t.Fatalf("v:2 must be rejected as invalid manifest, got %v", err)
	}
	// Bad hex -> rejected
	if _, err := ParseChunkManifest([]byte(`{"v":1,"size":1048576,"chunks":["zz"]}`)); err == nil || errors.Is(err, ErrNotManifest) {
		t.Fatalf("bad hex must be rejected as invalid manifest, got %v", err)
	}
	// >100000 chunks -> rejected
	bigChunks := make([]string, MaxManifestChunks+1)
	for i := range bigChunks {
		bigChunks[i] = `"` + h1 + `"`
	}
	if _, err := ParseChunkManifest([]byte(fmt.Sprintf(`{"v":1,"size":1048576,"chunks":[%s]}`, strings.Join(bigChunks, ",")))); err == nil || errors.Is(err, ErrNotManifest) {
		t.Fatalf(">100000 chunks must be rejected, got %v", err)
	}
	// >4 GiB -> rejected
	if _, err := ParseChunkManifest([]byte(fmt.Sprintf(`{"v":1,"size":%d,"chunks":["%s"]}`, int64(MaxManifestVolume)+1, h1))); err == nil || errors.Is(err, ErrNotManifest) {
		t.Fatalf(">4GiB size must be rejected, got %v", err)
	}
	// Genuine non-manifest -> ErrNotManifest
	if _, err := ParseChunkManifest([]byte(`{"subject":"hello","body":"world"}`)); !errors.Is(err, ErrNotManifest) {
		t.Fatalf("non-manifest JSON must return ErrNotManifest, got %v", err)
	}
}

func TestManifestTotalTaxation(t *testing.T) {
	l, ts, _ := setupPorto(t)

	// 100 distinct random 1-MiB slices: all free (free tier), no booking.
	const n = 100
	chunks := make([]string, n)
	for i := 0; i < n; i++ {
		c := make([]byte, MiB)
		if _, err := rand.Read(c); err != nil {
			t.Fatal(err)
		}
		sha, charged := uploadChunk(t, ts.URL, "tok-carol", c)
		if charged != 0 {
			t.Fatalf("slice %d charged %d msat, want 0 (free tier)", i, charged)
		}
		chunks[i] = sha
	}

	// Manifest declaring the 100 MiB logical total → charged ONCE: 594 sats.
	man := manifestJSON(t, n*MiB, chunks)
	manSha := sha256.Sum256(man)
	manShaHex := hex.EncodeToString(manSha[:])
	bal0 := balance(t, l, "carol")
	sha, charged := uploadChunk(t, ts.URL, "tok-carol", man)
	if sha != manShaHex {
		t.Fatalf("manifest sha %s, want %s", sha, manShaHex)
	}
	if charged != 594_000 {
		t.Fatalf("100 MiB manifest charged_msat = %d, want 594000 (594 sats)", charged)
	}
	if got, want := balance(t, l, "carol"), bal0-594_000; got != want {
		t.Fatalf("balance = %d, want %d", got, want)
	}
	// exactly one fee row, on the manifest sha, with the daily-rate stamp
	rows, _, err := l.StatementChain("carol", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var feeRows int
	for _, r := range rows {
		if r.Kind == "fee" && strings.HasPrefix(r.Ref, "blob:") {
			feeRows++
			if r.Ref != "blob:"+manShaHex || r.DeltaMsat != -594_000 {
				t.Fatalf("fee row ref=%s delta=%d, want blob:%s…/-594000", r.Ref, r.DeltaMsat, manShaHex[:12])
			}
			if r.RateMEur == nil || *r.RateMEur != 50_000_000 {
				t.Fatalf("fee row rate stamp %v, want 5e7", r.RateMEur)
			}
		}
	}
	if feeRows != 1 {
		t.Fatalf("blob fee rows = %d, want exactly 1", feeRows)
	}

	// Dedup: re-uploading the same manifest costs nothing.
	if _, charged := uploadChunk(t, ts.URL, "tok-carol", man); charged != 0 {
		t.Fatalf("manifest re-upload charged %d, want 0", charged)
	}

	// 1000 MiB tier-2 math through the handler. The manifest lists dave's one
	// verified 1-MiB chunk 1000×: verification sums per ENTRY, so the declared
	// total is enforced and taxed exactly while the unit test stays light.
	c1 := make([]byte, MiB)
	if _, err := rand.Read(c1); err != nil {
		t.Fatal(err)
	}
	dsha, _ := uploadChunk(t, ts.URL, "tok-dave", c1)
	bigChunks := make([]string, 1000)
	for i := range bigChunks {
		bigChunks[i] = dsha
	}
	big := manifestJSON(t, 1000*MiB, bigChunks)
	dbal0 := balance(t, l, "dave")
	if _, charged := uploadChunk(t, ts.URL, "tok-dave", big); charged != 2_394_000 {
		t.Fatalf("1000 MiB manifest charged_msat = %d, want 2394000", charged)
	}
	if got, want := balance(t, l, "dave"), dbal0-2_394_000; got != want {
		t.Fatalf("dave balance = %d, want %d", got, want)
	}
}

func TestManifestBypassRegressionF1(t *testing.T) {
	l, ts, _ := setupPorto(t)

	c1 := make([]byte, MiB)
	if _, err := rand.Read(c1); err != nil {
		t.Fatal(err)
	}
	csha, _ := uploadChunk(t, ts.URL, "tok-carol", c1)
	chunks100 := make([]string, 100)
	for i := range chunks100 {
		chunks100[i] = `"` + csha + `"`
	}
	chunkList := strings.Join(chunks100, ",")

	// Bypass vector (a): float-formatted size "104857600.0" -> must be taxed 594,000 msat (NOT 0)
	rawFloat := []byte(fmt.Sprintf(`{"v":1,"size":104857600.0,"chunks":[%s]}`, chunkList))
	bal0 := balance(t, l, "carol")
	_, chargedFloat := uploadChunk(t, ts.URL, "tok-carol", rawFloat)
	if chargedFloat != 594_000 {
		t.Fatalf("F1 float-size manifest charged %d msat, want 594000 (594 sats)", chargedFloat)
	}
	if got, want := balance(t, l, "carol"), bal0-594_000; got != want {
		t.Fatalf("balance after float-size manifest = %d, want %d", got, want)
	}

	// Bypass vector (b): case collision {"v":1,...,"V":2} -> must be taxed 594,000 msat (NOT 0)
	rawCase := []byte(fmt.Sprintf(`{"v":1,"size":104857600,"chunks":[%s],"V":2}`, chunkList))
	bal1 := balance(t, l, "carol")
	_, chargedCase := uploadChunk(t, ts.URL, "tok-carol", rawCase)
	if chargedCase != 594_000 {
		t.Fatalf("F1 case-collision (V:2) manifest charged %d msat, want 594000 (594 sats)", chargedCase)
	}
	if got, want := balance(t, l, "carol"), bal1-594_000; got != want {
		t.Fatalf("balance after V:2 manifest = %d, want %d", got, want)
	}
}

func TestManifestVerification(t *testing.T) {
	l, ts, _ := setupPorto(t)

	c1 := make([]byte, MiB)
	if _, err := rand.Read(c1); err != nil {
		t.Fatal(err)
	}
	c1sha, _ := uploadChunk(t, ts.URL, "tok-carol", c1)
	carolBal := balance(t, l, "carol")
	carol, err := l.GetAccount("carol")
	if err != nil {
		t.Fatal(err)
	}

	// Size lie: declares 100 MiB but the chunk sum is 1 MiB → 400, no booking.
	lie := manifestJSON(t, 100*MiB, []string{c1sha})
	lieSha := sha256.Sum256(lie)
	code, body := driveReq(t, "POST", ts.URL+"/v1/blob", "tok-carol", string(lie))
	if code != 400 || !strings.Contains(string(body), "manifest chunk verification failed") {
		t.Fatalf("size lie: %d %s, want 400 verification failed", code, body)
	}
	if balance(t, l, "carol") != carolBal {
		t.Fatal("size lie changed the balance")
	}
	if ok, _ := l.HasBlobAccess(carol.ID, lieSha); ok {
		t.Fatal("size lie stored a blob_ref")
	}

	// Missing chunk (never uploaded) → 400.
	rndSha := make([]byte, 32)
	rand.Read(rndSha)
	code, _ = driveReq(t, "POST", ts.URL+"/v1/blob", "tok-carol",
		string(manifestJSON(t, MiB, []string{hex.EncodeToString(rndSha)})))
	if code != 400 {
		t.Fatalf("missing chunk: %d, want 400", code)
	}

	// Foreign chunk (carol's slice, eve's manifest — no ACL) → 400, not 402.
	code, _ = driveReq(t, "POST", ts.URL+"/v1/blob", "tok-eve", string(manifestJSON(t, MiB, []string{c1sha})))
	if code != 400 {
		t.Fatalf("foreign chunk: %d, want 400", code)
	}

	// Fail-closed: manifest-shaped blob with bad chunk hex or non-integer size → 400 invalid manifest (NOT stored for free).
	odd := []byte(`{"v":1,"size":999999999,"chunks":["zz"]}`)
	oddSha := sha256.Sum256(odd)
	code, body = driveReq(t, "POST", ts.URL+"/v1/blob", "tok-carol", string(odd))
	if code != 400 || !strings.Contains(string(body), "invalid manifest") {
		t.Fatalf("malformed manifest JSON blob: %d %s, want 400 invalid manifest", code, body)
	}
	if ok, _ := l.HasBlobAccess(carol.ID, oddSha); ok {
		t.Fatal("malformed manifest blob was stored")
	}

	// Genuine non-manifest JSON (no {v,size,chunks}) → plain small blob path, free, stored.
	plain := []byte(`{"subject":"hello","body":"normal small json blob"}`)
	plainSha := sha256.Sum256(plain)
	code, body = driveReq(t, "POST", ts.URL+"/v1/blob", "tok-carol", string(plain))
	if code != 200 {
		t.Fatalf("non-manifest JSON blob: %d %s, want 200", code, body)
	}
	var up struct {
		Charged int64 `json:"charged_msat"`
	}
	json.Unmarshal(body, &up)
	if up.Charged != 0 {
		t.Fatalf("non-manifest small blob charged %d, want 0", up.Charged)
	}
	if ok, _ := l.HasBlobAccess(carol.ID, plainSha); !ok {
		t.Fatal("non-manifest blob was not stored")
	}
}

func TestManifestInsufficientBalance(t *testing.T) {
	l, ts, _ := setupPorto(t)

	// eve (broke): the 1-MiB slice is free, but the 2-MiB manifest fee is not.
	c1 := make([]byte, MiB)
	if _, err := rand.Read(c1); err != nil {
		t.Fatal(err)
	}
	c1sha, charged := uploadChunk(t, ts.URL, "tok-eve", c1)
	if charged != 0 {
		t.Fatalf("broke-account slice charged %d, want 0", charged)
	}
	man := manifestJSON(t, 2*MiB, []string{c1sha, c1sha}) // 2 entries × 1 MiB = declared 2 MiB
	manSha := sha256.Sum256(man)
	code, body := driveReq(t, "POST", ts.URL+"/v1/blob", "tok-eve", string(man))
	if code != 402 {
		t.Fatalf("broke manifest upload: %d %s, want 402", code, body)
	}
	var e402 struct {
		FeeMsat int64 `json:"fee_msat"`
	}
	if err := json.Unmarshal(body, &e402); err != nil || e402.FeeMsat != 6_000 {
		t.Fatalf("402 body fee_msat = %d (%s), want 6000", e402.FeeMsat, body)
	}
	eve, err := l.GetAccount("eve")
	if err != nil {
		t.Fatal(err)
	}
	if balance(t, l, "eve") != 0 {
		t.Fatal("402 changed the balance")
	}
	if ok, _ := l.HasBlobAccess(eve.ID, manSha); ok {
		t.Fatal("402 stored the manifest anyway")
	}
}

func TestPortoQuote(t *testing.T) {
	l, ts, _ := setupPorto(t)

	rowsBefore, _, err := l.StatementChain("carol", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	bal0 := balance(t, l, "carol")

	code, body := driveReq(t, "POST", ts.URL+"/v1/porto/quote", "tok-carol",
		map[string]any{"bytes": 100 * MiB})
	if code != 200 {
		t.Fatalf("quote: %d %s", code, body)
	}
	var q struct {
		Bytes    int64 `json:"bytes"`
		FeeMsat  int64 `json:"fee_msat"`
		FeeSats  int64 `json:"fee_sats"`
		RateMEur int64 `json:"rate_meur_per_btc"`
		Staffel  *struct {
			FreeMB int64 `json:"free_mb"`
			Tiers  []struct {
				UpToMB int64 `json:"up_to_mb"`
				MEurMB int64 `json:"meur_per_mb"`
			} `json:"tiers"`
		} `json:"staffel"`
	}
	if err := json.Unmarshal(body, &q); err != nil {
		t.Fatalf("quote decode: %v (%s)", err, body)
	}
	if q.Bytes != 100*MiB || q.FeeMsat != 594_000 || q.FeeSats != 594 || q.RateMEur != 50_000_000 {
		t.Fatalf("quote = %+v, want bytes=%d fee_msat=594000 fee_sats=594 rate=5e7", q, 100*MiB)
	}
	if q.Staffel == nil || q.Staffel.FreeMB != 1 || len(q.Staffel.Tiers) != 2 ||
		q.Staffel.Tiers[0].UpToMB != 100 || q.Staffel.Tiers[0].MEurMB != 3 ||
		q.Staffel.Tiers[1].UpToMB != 1000 || q.Staffel.Tiers[1].MEurMB != 1 {
		t.Fatalf("quote staffel: %s", body)
	}
	// READ-ONLY: no booking, no balance change
	if balance(t, l, "carol") != bal0 {
		t.Fatal("quote changed the balance")
	}
	rowsAfter, _, err := l.StatementChain("carol", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rowsAfter) != len(rowsBefore) {
		t.Fatalf("quote wrote %d txlog rows, want 0", len(rowsAfter)-len(rowsBefore))
	}

	// Zero size → zero fee; free tier → zero fee.
	code, body = driveReq(t, "POST", ts.URL+"/v1/porto/quote", "tok-carol", map[string]any{"bytes": 0})
	if code != 200 || !strings.Contains(string(body), `"fee_msat":0`) {
		t.Fatalf("quote(0): %d %s", code, body)
	}
	code, body = driveReq(t, "POST", ts.URL+"/v1/porto/quote", "tok-carol", map[string]any{"bytes": MiB})
	if code != 200 || !strings.Contains(string(body), `"fee_sats":0`) {
		t.Fatalf("quote(1MiB): %d %s", code, body)
	}

	// Validation + auth: negative, overflow (>4GiB, 1e14), missing, wrong method, no token.
	if code, _ := driveReq(t, "POST", ts.URL+"/v1/porto/quote", "tok-carol", map[string]any{"bytes": -1}); code != 400 {
		t.Fatalf("quote(-1): %d, want 400", code)
	}
	if code, _ := driveReq(t, "POST", ts.URL+"/v1/porto/quote", "tok-carol", map[string]any{"bytes": int64(100_000_000_000_000)}); code != 400 {
		t.Fatalf("quote(1e14): %d, want 400 (F4 overflow guard)", code)
	}
	if code, _ := driveReq(t, "POST", ts.URL+"/v1/porto/quote", "tok-carol", map[string]any{"bytes": int64(MaxManifestVolume) + 1}); code != 400 {
		t.Fatalf("quote(4GiB+1): %d, want 400", code)
	}
	if code, _ := driveReq(t, "POST", ts.URL+"/v1/porto/quote", "tok-carol", map[string]any{}); code != 400 {
		t.Fatalf("quote({}): %d, want 400", code)
	}
	if code, _ := driveReq(t, "GET", ts.URL+"/v1/porto/quote", "tok-carol", nil); code != 405 {
		t.Fatalf("quote GET: %d, want 405", code)
	}
	if code, _ := driveReq(t, "POST", ts.URL+"/v1/porto/quote", "", map[string]any{"bytes": 1}); code != 401 {
		t.Fatalf("quote unauthenticated: %d, want 401", code)
	}
}
