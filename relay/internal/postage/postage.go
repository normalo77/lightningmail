// Package postage: porto calculation from relay config (spec §7.2) plus
// Empfänger-Preisfindung/Reziprozität (porto-reziprozitaet-plan v3.1 §2/§3.2):
// RequiredSats is the ONE source of truth for the receiver-side minimum —
// used by the profile quote (profile.go), the LN ingest (cmd/relayd) and
// (ab P2) the sender-side quote flow.
package postage

import (
	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/rates"
)

type Service struct {
	cfg  *config.Config
	feed *rates.Feed // nil-tolerant: ohne Kurs gelten die statischen sats-Fallbacks
}

// New: feed is optional (nil = unrated → static foreign_sats/welcome_sats).
func New(cfg *config.Config, feed *rates.Feed) *Service {
	return &Service{cfg: cfg, feed: feed}
}

// ForeignSats returns the postage price for a stranger.
func (s *Service) ForeignSats() int64 {
	return s.cfg.Postage.ForeignSats
}

// WelcomeSats returns the service-registration advance (envelope signup tag
// 0x0A, E2): covers the service's reply postage, NOT a first-contact premium.
func (s *Service) WelcomeSats() int64 {
	return s.cfg.Postage.WelcomeSats
}

// MinSats — deprecated (E5): the field is kept so old YAMLs still parse,
// but it is validated and enforced nowhere anymore.
func (s *Service) MinSats() int64 {
	return s.cfg.Postage.MinSats
}

// PostageSatsFromMEur converts a value-defined postage price in milli-EUR
// (e.g. 50 = 5 EUR-cent) into whole satoshis via rateMEurPerBtc (EUR/BTC * 1000),
// rounded up (minimum 1 sat when positive). Single rounding site — callers
// must not round again.
func PostageSatsFromMEur(meur, rateMEurPerBtc int64) int64 {
	if meur <= 0 || rateMEurPerBtc <= 0 {
		return 0
	}
	sats := (meur*100000000 + rateMEurPerBtc - 1) / rateMEurPerBtc
	if sats < 1 {
		return 1
	}
	return sats
}

// EffectiveSats resolves base and welcome postage in sats: when
// postage.foreign_meur is configured (e.g. 50 = 5 EUR-cent) and a BTC/EUR rate
// is available, postage tracks the EUR value dynamically; otherwise falls back
// to static foreign_sats / welcome_sats.
func EffectiveSats(cfg *config.Config, feed *rates.Feed) (foreign, welcome int64) {
	if cfg.Postage.ForeignMEur > 0 && feed != nil {
		if rate, ok := feed.Current(); ok && rate.MEurPerBtc > 0 {
			wMEur := cfg.Postage.WelcomeMEur
			if wMEur <= 0 {
				wMEur = cfg.Postage.ForeignMEur * 3
			}
			return PostageSatsFromMEur(cfg.Postage.ForeignMEur, rate.MEurPerBtc),
				PostageSatsFromMEur(wMEur, rate.MEurPerBtc)
		}
	}
	return cfg.Postage.ForeignSats, cfg.Postage.WelcomeSats
}

func (s *Service) EffectiveSats() (foreign, welcome int64) {
	return EffectiveSats(s.cfg, s.feed)
}

// RequiredSats: receiver-side minimum postage for one letter (plan v3.1 §2):
//
//	required(B→A, signup) = max( basis(R, signup), overrideEff(A, signup), lastPaid[A][H_B] )
//
// basis = signup ? welcome : foreign (EUR-dynamic when a rate is available);
// overrideEff = per-account override in meur (E4: capped at 100 €), tripled on
// signup (E2: service-registration advance); lastPaidMsat = base postage the
// recipient last paid this sender (WITHOUT tip/welcome — E2), rounded up to sats
// so enforcement never demands less than was paid. basis labels the winner:
// "default" | "override" | "reciprocity".
func RequiredSats(cfg *config.Config, feed *rates.Feed, overrideMEur, lastPaidMsat int64, signup bool) (int64, string) {
	foreign, welcome := EffectiveSats(cfg, feed)
	sats, basis := foreign, "default"
	if signup {
		sats = welcome
	}
	if overrideMEur > config.MaxPostageOverrideMEur {
		overrideMEur = config.MaxPostageOverrideMEur // E4: cap; signup 3× → up to 300 € (gewollt)
	}
	if overrideMEur > 0 && feed != nil {
		if rate, ok := feed.Current(); ok && rate.MEurPerBtc > 0 {
			eff := overrideMEur
			if signup {
				eff *= 3 // E2: Welcome-Vorschuss = 3× Override
			}
			if ov := PostageSatsFromMEur(eff, rate.MEurPerBtc); ov > sats {
				sats, basis = ov, "override"
			}
		}
	}
	if lastPaidMsat > 0 {
		if last := (lastPaidMsat + 999) / 1000; last > sats {
			sats, basis = last, "reciprocity"
		}
	}
	return sats, basis
}

func (s *Service) RequiredSats(overrideMEur, lastPaidMsat int64, signup bool) (int64, string) {
	return RequiredSats(s.cfg, s.feed, overrideMEur, lastPaidMsat, signup)
}
