// Etappe 7 — byte postage (§22): storage price per byte at blob upload.
// Value-defined in milli-EUR per MiB (§26) → msat via daily rate (§25 feed),
// rounded up (nobody stores for free). Booked as kind='fee' with
// ref='blob:<sha256>' — operator income, no schema migration needed.
// Dedup: a fresh blob_refs row = this account's first upload → only then
// is it charged; uploading the same blob again costs nothing (money identity).
package relaysrv

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// BytePortoMsat: msat price for sizeBytes at bp milli-EUR/MiB and rate
// rateMEurPerBtc (EUR/BTC × 1000). Rounded in two steps, int64-safe:
// cost_meur_x1000 = ceil(size*bp*1000/MiB); msat = ceil(x1000*1e8/rate).
// Flat-rate legacy formula; production callers use BytePortoStaffelMsat
// since §30.2 (kept for the flat-rate unit test).
func BytePortoMsat(sizeBytes, bp, rateMEurPerBtc int64) int64 {
	if bp <= 0 || rateMEurPerBtc <= 0 || sizeBytes <= 0 {
		return 0
	}
	const MiB = int64(1024 * 1024)
	x1000 := (sizeBytes*bp*1000 + MiB - 1) / MiB
	return (x1000*100000000 + rateMEurPerBtc - 1) / rateMEurPerBtc
}

// §30.2 tier constants (Bernd 'Variante 2'): prices in milli-EUR per MiB,
// i.e. 3 = 0.3 ct/MiB. Fixed by resolution, NOT configurable — the config
// field byte_porto_meur_per_mb only gates the feature on/off (>0).
const (
	StaffelFreeMB    = 1   // free up to this size (inclusive), in MiB
	StaffelTier1MB   = 100 // tier-1 ceiling in MiB (tier 2 is unbounded)
	StaffelTier1MEur = 3   // 0.3 ct/MiB above the free tier
	StaffelTier2MEur = 1   // 0.1 ct/MiB above tier 1
)

// BytePortoStaffelMsat: §30.2 marginal byte-postage tiers, priced per blob:
//   - up to 1 MiB:          free
//   - above 1..100 MiB:     3 milli-EUR/MiB (0.3 ct)
//   - above 100 MiB:        1 milli-EUR/MiB (0.1 ct), top tier unbounded
//
// Only the part of the size inside each tier is charged (marginal), each
// tier rounds up to whole milli-EUR, then the same second ceil step as
// BytePortoMsat converts to msat — int64-safe for any realistic blob size.
func BytePortoStaffelMsat(sizeBytes, rateMEurPerBtc int64) int64 {
	if rateMEurPerBtc <= 0 || sizeBytes <= 0 {
		return 0
	}
	const MiB = int64(1024 * 1024)
	upTo := [3]int64{StaffelFreeMB * MiB, StaffelTier1MB * MiB, -1} // -1 = unbounded
	meur := [3]int64{0, StaffelTier1MEur, StaffelTier2MEur}
	var x1000, prev int64 // milli-EUR total; current tier start in bytes
	for i := range upTo {
		if sizeBytes <= prev {
			break
		}
		end := sizeBytes
		if upTo[i] >= 0 && upTo[i] < end {
			end = upTo[i]
		}
		if meur[i] > 0 {
			x1000 += ((end-prev)*meur[i]*1000 + MiB - 1) / MiB
		}
		if upTo[i] < 0 {
			break
		}
		prev = upTo[i]
	}
	if x1000 == 0 {
		return 0
	}
	return (x1000*100000000 + rateMEurPerBtc - 1) / rateMEurPerBtc
}

// PostageSatsFromMEur moved to internal/postage (Porto-Reziprozität P1,
// F-03): one rounding source shared by HTTP server, quote and LN ingest.

// MaxRoutingFeeMsat returns the hard 0.3% (3000 ppm) routing-fee ceiling in msat
// reserved from the sender before dispatching a Lightning payment.
func MaxRoutingFeeMsat(amtSats int64) int64 {
	if amtSats <= 0 {
		return 0
	}
	return amtSats * 3 // amtSats * 1000 msat * 0.003 = amtSats * 3 msat
}

// staffelSchedule is the §30.2 tier table exposed to clients: /health
// (byte_porto_staffel) and POST /v1/porto/quote (staffel) share this exact
// object so client-side estimates always match the server's charging.
func staffelSchedule() map[string]any {
	return map[string]any{
		"free_mb": StaffelFreeMB,
		"tiers": []map[string]any{
			{"up_to_mb": StaffelTier1MB, "meur_per_mb": StaffelTier1MEur},
			{"up_to_mb": 1000, "meur_per_mb": StaffelTier2MEur}, // top tier is unbounded; 1000 = documented max (§30.2)
		},
	}
}

// ErrNotManifest indicates a normal plain blob (not manifest-shaped).
// Any other error from ParseChunkManifest means the blob is manifest-shaped
// ({v,size,chunks} keys present) but malformed or over cap — fail-closed.
var ErrNotManifest = errors.New("not a manifest")

// Verification and volume caps shared between upload taxation and cross-relay mirror.
// 1000 MiB in 1-MiB slices = 1000 chunks; envelope MAX_REFS=255 is separate (attachment count).
// shortcut: fixed caps, only raise together with CHUNK/blob_max_bytes changes.
const (
	MaxManifestChunks = 100_000
	MaxManifestVolume = 4 << 30 // 4 GiB
)

// ChunkManifest mirrors the client's chunked-attachment manifest (chunks.ts).
type ChunkManifest struct {
	Size   int64
	Chunks [][32]byte
}

// ParseChunkManifest strictly parses a chunked-file manifest for both upload
// taxation and cross-relay mirror walk. Decodes into map[string]json.RawMessage
// so only exact lowercase keys ("v", "size", "chunks") are inspected — matching
// JS JSON.parse and closing Go struct case-insensitivity and float-size gaps.
func ParseChunkManifest(raw []byte) (ChunkManifest, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '{' {
		return ChunkManifest{}, ErrNotManifest
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(t, &obj); err != nil {
		return ChunkManifest{}, ErrNotManifest
	}
	vRaw, hasV := obj["v"]
	sRaw, hasS := obj["size"]
	cRaw, hasC := obj["chunks"]
	if !hasV || !hasS || !hasC {
		return ChunkManifest{}, ErrNotManifest
	}
	var v float64
	if err := json.Unmarshal(vRaw, &v); err != nil || v != 1 {
		return ChunkManifest{}, fmt.Errorf("invalid manifest v")
	}
	var fsize float64
	if err := json.Unmarshal(sRaw, &fsize); err != nil {
		return ChunkManifest{}, fmt.Errorf("invalid manifest size")
	}
	size := int64(fsize)
	if fsize <= 0 || float64(size) != fsize || size > MaxManifestVolume {
		return ChunkManifest{}, fmt.Errorf("invalid manifest size %v", fsize)
	}
	var hexChunks []string
	if err := json.Unmarshal(cRaw, &hexChunks); err != nil || len(hexChunks) == 0 || len(hexChunks) > MaxManifestChunks {
		return ChunkManifest{}, fmt.Errorf("invalid manifest chunks")
	}
	parts := make([][32]byte, len(hexChunks))
	for i, c := range hexChunks {
		b, err := hex.DecodeString(c)
		if err != nil || len(b) != 32 {
			return ChunkManifest{}, fmt.Errorf("invalid manifest chunk %d", i)
		}
		parts[i] = [32]byte(b)
	}
	return ChunkManifest{Size: size, Chunks: parts}, nil
}
