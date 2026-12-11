// Porto-Reziprozität P1: RequiredSats — the ONE receiver-side formula
// (max of basis/override/lastPaid, welcome/signup 3×, E4 cap, single rounding).
package postage

import (
	"testing"

	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/rates"
)

// static cfg: 10 sats stranger, welcome 30 (3×) — no EUR dynamics.
func staticCfg() *config.Config {
	return &config.Config{Postage: config.Postage{ForeignSats: 10, WelcomeSats: 30}}
}

// dynamic cfg: foreign_meur 20 (2 ct); at 50,000 EUR/BTC → 40 sats,
// welcome (3×20 meur) → 120 sats.
func dynamicCfg() *config.Config {
	return &config.Config{Postage: config.Postage{ForeignSats: 10, WelcomeSats: 30, ForeignMEur: 20}}
}

func feed50k() *rates.Feed { return rates.NewFeed("", 50_000) } // MEurPerBtc = 50e6

func TestRequiredSatsMaxFormula(t *testing.T) {
	// no override, no memory → relay default
	if s, b := RequiredSats(staticCfg(), nil, 0, 0, false); s != 10 || b != "default" {
		t.Fatalf("default: got %d/%s, want 10/default", s, b)
	}
	// override 50 meur (5 ct) at 50k EUR/BTC → 100 sats > foreign 40
	if s, b := RequiredSats(dynamicCfg(), feed50k(), 50, 0, false); s != 100 || b != "override" {
		t.Fatalf("override: got %d/%s, want 100/override", s, b)
	}
	// memory (300 sats) above both → reciprocity wins
	if s, b := RequiredSats(dynamicCfg(), feed50k(), 50, 300_000, false); s != 300 || b != "reciprocity" {
		t.Fatalf("reciprocity: got %d/%s, want 300/reciprocity", s, b)
	}
	// memory below both → does not lower the price
	if s, b := RequiredSats(dynamicCfg(), feed50k(), 50, 20_000, false); s != 100 || b != "override" {
		t.Fatalf("memory-low: got %d/%s, want 100/override", s, b)
	}
}

func TestRequiredSatsSignupTriple(t *testing.T) {
	// signup without override → welcome basis (3× foreign)
	if s, b := RequiredSats(staticCfg(), nil, 0, 0, true); s != 30 || b != "default" {
		t.Fatalf("signup default: got %d/%s, want 30/default", s, b)
	}
	// signup with override → 3× override (E2 service-registration advance):
	// 100,000 meur (100 €) ×3 at 50k EUR/BTC = 600,000 sats (> welcome 120)
	if s, b := RequiredSats(dynamicCfg(), feed50k(), 100_000, 0, true); s != 600_000 || b != "override" {
		t.Fatalf("signup override: got %d/%s, want 600000/override", s, b)
	}
	// signup + memory: memory stays UN-multiplied (E2: advance never ratchets)
	if s, b := RequiredSats(dynamicCfg(), feed50k(), 0, 150_000, true); s != 150 || b != "reciprocity" {
		t.Fatalf("signup memory: got %d/%s, want 150/reciprocity", s, b)
	}
}

func TestRequiredSatsOverrideCap(t *testing.T) {
	// E4: 200 € override is clamped to 100 € = 200,000 sats at 50k EUR/BTC
	if s, _ := RequiredSats(dynamicCfg(), feed50k(), 200_000, 0, false); s != 200_000 {
		t.Fatalf("cap: got %d, want 200000 (clamped to 100 EUR)", s)
	}
	// signup on the capped override → 3× 100 € = 600,000 sats (300 € gewollt)
	if s, _ := RequiredSats(dynamicCfg(), feed50k(), 200_000, 0, true); s != 600_000 {
		t.Fatalf("cap signup: got %d, want 600000", s)
	}
}

func TestRequiredSatsRatchet(t *testing.T) {
	// A paid 100 sats to B → B's reply to A requires ≥ 100 (via A's memory of…
	// here: recipient memory of what IT last paid the sender).
	if s, b := RequiredSats(staticCfg(), nil, 0, 100_000, false); s != 100 || b != "reciprocity" {
		t.Fatalf("ratchet up: got %d/%s, want 100/reciprocity", s, b)
	}
	// price lowered → memory follows DOWN (no permanent floor, F-05)
	if s, b := RequiredSats(staticCfg(), nil, 0, 5_000, false); s != 10 || b != "default" {
		t.Fatalf("ratchet down: got %d/%s, want 10/default", s, b)
	}
	// msat remainder rounds UP: never demand less than was paid
	if s, _ := RequiredSats(staticCfg(), nil, 0, 10_001, false); s != 11 {
		t.Fatalf("msat ceil: got %d, want 11", s)
	}
}

func TestRequiredSatsRateMonotony(t *testing.T) {
	// same 50-meur override: BTC price doubles → sats price halves (recipient
	// quotes honestly in EUR; the ratchet follows the FX move, plan §4).
	lo := rates.NewFeed("", 50_000)  // 50e6 meur/btc
	hi := rates.NewFeed("", 100_000) // 100e6 meur/btc
	s1, _ := RequiredSats(dynamicCfg(), lo, 50, 0, false)
	s2, _ := RequiredSats(dynamicCfg(), hi, 50, 0, false)
	if s1 != 100 || s2 != 50 || s2 >= s1 {
		t.Fatalf("rate monotony: got %d→%d, want 100→50", s1, s2)
	}
}

func TestRequiredSatsUnratedOverrideIgnored(t *testing.T) {
	// no feed / no rate → meur values are not convertible: fall back to
	// static sats defaults, override contributes nothing (never guess a rate).
	if s, b := RequiredSats(dynamicCfg(), nil, 100_000, 0, false); s != 10 || b != "default" {
		t.Fatalf("unrated nil feed: got %d/%s, want 10/default", s, b)
	}
	if s, b := RequiredSats(dynamicCfg(), rates.NewFeed("", 0), 100_000, 0, false); s != 10 || b != "default" {
		t.Fatalf("unrated empty feed: got %d/%s, want 10/default", s, b)
	}
}

func TestEffectiveSatsMatchesOldRelaySrvBehavior(t *testing.T) {
	// static fallback
	if f, w := EffectiveSats(staticCfg(), nil); f != 10 || w != 30 {
		t.Fatalf("static: got %d/%d, want 10/30", f, w)
	}
	// EUR-dynamic: 20 meur at 50k = 40 sats; welcome default 3× = 60 meur = 120 sats
	if f, w := EffectiveSats(dynamicCfg(), feed50k()); f != 40 || w != 120 {
		t.Fatalf("dynamic: got %d/%d, want 40/120", f, w)
	}
	// explicit welcome_meur wins over the 3× default
	cfg := dynamicCfg()
	cfg.Postage.WelcomeMEur = 40 // 80 sats
	if f, w := EffectiveSats(cfg, feed50k()); f != 40 || w != 80 {
		t.Fatalf("welcome_meur: got %d/%d, want 40/80", f, w)
	}
	// feed present but foreign_meur unset → static
	if f, w := EffectiveSats(staticCfg(), feed50k()); f != 10 || w != 30 {
		t.Fatalf("no meur: got %d/%d, want 10/30", f, w)
	}
}

func TestServiceMethods(t *testing.T) {
	svc := New(dynamicCfg(), feed50k())
	if f, w := svc.EffectiveSats(); f != 40 || w != 120 {
		t.Fatalf("svc EffectiveSats: got %d/%d", f, w)
	}
	if s, b := svc.RequiredSats(50, 0, false); s != 100 || b != "override" {
		t.Fatalf("svc RequiredSats: got %d/%s", s, b)
	}
	if svc.ForeignSats() != 10 || svc.WelcomeSats() != 30 || svc.MinSats() != 0 {
		t.Fatal("static accessors broken")
	}
	// nil feed tolerated (E5: no rate → static fallbacks)
	nilSvc := New(staticCfg(), nil)
	if s, _ := nilSvc.RequiredSats(0, 0, false); s != 10 {
		t.Fatalf("nil feed svc: got %d, want 10", s)
	}
}
