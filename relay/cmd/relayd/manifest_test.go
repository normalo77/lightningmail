package main

// Unit tests for the mirror manifest walk parser (shared with upload taxation
// via relaysrv.ParseChunkManifest) — no LND, no network.
// Fixtures mirror what client/src/chunks.ts manifestBytes() actually emits.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/lightningmail/relay/internal/relaysrv"
)

func hexRef(b byte) string {
	var h [32]byte
	h[0] = b
	return hex.EncodeToString(h[:])
}

func TestParseChunkManifestRealShape(t *testing.T) {
	// exact JSON.stringify(manifestBytes) output: {"v":1,"size":N,"chunks":[hex…]}
	raw := []byte(fmt.Sprintf(`{"v":1,"size":3145728,"chunks":["%s","%s","%s"]}`, hexRef(1), hexRef(2), hexRef(3)))
	man, err := relaysrv.ParseChunkManifest(raw)
	if err != nil {
		t.Fatalf("real manifest rejected: %v", err)
	}
	if man.Size != 3145728 || len(man.Chunks) != 3 {
		t.Fatalf("parts=%d size=%d", len(man.Chunks), man.Size)
	}
	want, _ := hex.DecodeString(hexRef(2))
	if man.Chunks[1] != ([32]byte)(want) {
		t.Fatal("slice ref decoded wrong")
	}
}

func TestParseChunkManifestNotManifest(t *testing.T) {
	nonManifests := [][]byte{
		{0x00, 0x01, 0x02, 0xff, 0xfe},        // binary blob
		[]byte(`{"subject":"hi","body":"x"}`), // payload-style JSON
		[]byte(`{"v":1,"chunks":["aaaaaaaa"]}`),
		[]byte(`{"v":1,"size":1}`),
		[]byte(``), // empty
	}
	for _, raw := range nonManifests {
		if _, err := relaysrv.ParseChunkManifest(raw); !errors.Is(err, relaysrv.ErrNotManifest) {
			t.Fatalf("want ErrNotManifest for %q, got %v", raw, err)
		}
	}
}

func TestParseChunkManifestCapsAnd1000Slices(t *testing.T) {
	// F2 regression: 1000 slices (1000 MiB) must be accepted for cross-relay mirror
	const slices1000 = 1000
	inner1000 := make([]string, slices1000)
	for i := 0; i < slices1000; i++ {
		inner1000[i] = `"` + hexRef(byte(i)) + `"`
	}
	ok1000 := []byte(fmt.Sprintf(`{"v":1,"size":%d,"chunks":[%s]}`, int64(slices1000)*1048576, strings.Join(inner1000, ",")))
	man, err := relaysrv.ParseChunkManifest(ok1000)
	if err != nil || len(man.Chunks) != slices1000 || man.Size != int64(slices1000)*1048576 {
		t.Fatalf("1000 slices must parse for cross-relay mirror: len=%d size=%d err=%v", len(man.Chunks), man.Size, err)
	}

	// > MaxManifestChunks (100,000): rejected (manifest-shaped, so NOT ErrNotManifest)
	var sb strings.Builder
	sb.WriteString(`{"v":1,"size":1,"chunks":["`)
	sb.WriteString(hexRef(1))
	for i := 1; i <= relaysrv.MaxManifestChunks; i++ { // 100,001 entries total
		sb.WriteString(`","`)
		sb.WriteString(hexRef(byte(i)))
	}
	sb.WriteString(`"]}`)
	if _, err := relaysrv.ParseChunkManifest([]byte(sb.String())); err == nil || errors.Is(err, relaysrv.ErrNotManifest) {
		t.Fatalf(">100000 parts must be a logged rejection, got %v", err)
	}
	// volume > 4 GiB
	big := []byte(fmt.Sprintf(`{"v":1,"size":%d,"chunks":["%s"]}`, uint64(relaysrv.MaxManifestVolume)+1, hexRef(1)))
	if _, err := relaysrv.ParseChunkManifest(big); err == nil || errors.Is(err, relaysrv.ErrNotManifest) {
		t.Fatalf("over-volume manifest must be rejected, got %v", err)
	}
}

func TestParseChunkManifestStrictValidation(t *testing.T) {
	bad := [][]byte{
		[]byte(fmt.Sprintf(`{"v":2,"size":1,"chunks":["%s"]}`, hexRef(1))), // wrong version (manifest-shaped -> rejected)
		[]byte(`{"v":1,"size":1,"chunks":[42]}`),                           // non-string chunk
		[]byte(fmt.Sprintf(`{"v":1,"size":1,"chunks":["%s"]}`, strings.Repeat("z", 64))),
		[]byte(fmt.Sprintf(`{"v":1,"size":1,"chunks":["%s"]}`, strings.Repeat("a", 62))),
		[]byte(`{"v":1,"size":-2,"chunks":[]}`),
		[]byte(fmt.Sprintf(`{"v":1,"size":1.5,"chunks":["%s"]}`, hexRef(1))), // fractional size
	}
	for _, raw := range bad {
		if _, err := relaysrv.ParseChunkManifest(raw); err == nil || errors.Is(err, relaysrv.ErrNotManifest) {
			t.Fatalf("bad manifest accepted as plain/valid: %q -> %v", raw, err)
		}
	}
}
