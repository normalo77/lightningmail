// Etappe 7: byte-postage math (§22) — value-defined, rounded up, int64-safe.
package relaysrv

import "testing"

func TestBytePortoMsat(t *testing.T) {
	// reference: 1 ct = 0.01 EUR; rate 50,000 EUR/BTC = 5e7 mEUR/BTC
	// → 1 ct costs 0.01/50000 BTC = 2e-7 BTC = 20 sat = 20,000 msat.
	cases := []struct {
		size, bp, rate, want int64
		what                 string
	}{
		{1024 * 1024, 10, 50_000_000, 20_000, "1 MiB zu 1 ct/MiB = 20 sats"},
		{2621440, 10, 50_000_000, 50_000, "2,5 MiB = 2,5 ct = 50 sats"},
		{10 * 1024 * 1024, 10, 50_000_000, 200_000, "10 MiB = 10 ct = 200 sats"},
		{1, 10, 50_000_000, 2, "1 Byte rundet auf (x1000=1 → 2 msat)"},
		{1024, 0, 50_000_000, 0, "bp=0 → Byte-Porto aus"},
		{1024, 10, 0, 0, "kein Kurs → 0 (Handler blockiert vorher mit 503)"},
		{0, 10, 50_000_000, 0, "0 Bytes → 0"},
	}
	for _, c := range cases {
		if got := BytePortoMsat(c.size, c.bp, c.rate); got != c.want {
			t.Errorf("%s: BytePortoMsat(%d,%d,%d) = %d, want %d", c.what, c.size, c.bp, c.rate, got, c.want)
		}
	}
	// overflow guard: 100 MiB at 100 ct/MiB (= 10 EUR) must stay int64
	if got := BytePortoMsat(100*1024*1024, 100, 50_000_000); got != 20_000_000 { // 10 EUR = 2e4 sats
		t.Errorf("100MiB@10ct: %d, want 20000000 msat", got)
	}
}

// §30.2 marginal tiers — acceptance numbers at 50,000 EUR/BTC (5e7 mEUR/BTC):
// 1 mEUR = 1e-3/5e4 BTC = 2 sat = 2,000 msat → tier 1 = 6,000 msat/MiB.
func TestBytePortoStaffelMsat(t *testing.T) {
	const rate = int64(50_000_000)
	const MiB = int64(1024 * 1024)
	cases := []struct {
		size, want int64
		what       string
	}{
		{MiB / 2, 0, "0.5 MiB free"},
		{MiB, 0, "1 MiB free (inclusive)"},
		{10 * MiB, 54_000, "10 MiB: (10-1)*3 = 27 mEUR = 54 sats"},
		{100 * MiB, 594_000, "100 MiB: 99*3 = 297 mEUR = 594 sats"},
		{1000 * MiB, 2_394_000, "1000 MiB: 297 + 900*1 = 1197 mEUR = 2394 sats"},
		{2000 * MiB, 4_394_000, "top tier unbounded: 297 + 1900*1 = 2197 mEUR"},
		{0, 0, "empty blob"},
		{MiB + 1, 2, "first byte above the free tier rounds up (1 mEUR → 2 msat)"},
		{10*MiB + 1, 54_002, "fractional tail: 27 mEUR + 1 mEUR ceil"},
	}
	for _, c := range cases {
		if got := BytePortoStaffelMsat(c.size, rate); got != c.want {
			t.Errorf("%s: BytePortoStaffelMsat(%d,%d) = %d, want %d", c.what, c.size, rate, got, c.want)
		}
	}
	if got := BytePortoStaffelMsat(10*MiB, 0); got != 0 {
		t.Errorf("no rate → 0, got %d (handler blocks earlier with 503)", got)
	}
	if got := BytePortoStaffelMsat(-5, rate); got != 0 {
		t.Errorf("negative size → 0, got %d", got)
	}
}
