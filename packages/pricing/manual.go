package pricing

import "time"

const ManualProvider = "manual"

type ManualPrice struct {
	Market      string    `json:"market"`
	AmountMinor int64     `json:"amount_minor"`
	Note        string    `json:"note,omitempty"`
	SetAt       time.Time `json:"set_at"`
}

func ValidAmount(minor int64) bool { return minor > 0 && minor <= maxBracketMinor }

// Estimate chooses a current listing first. Manual prices remain effective
// until edited or removed, independently of provider cache expiry. An old
// listing is returned as stale for display only if there is no fallback.
func (p FleetPart) Estimate(market string, now time.Time) *Bracket {
	info, ok := markets[market]
	if !ok {
		return nil
	}
	var old *Bracket
	if p.Result != nil && p.Result.Currency == info.currency && p.Result.Market == market && p.Result.Provider != "" && p.Result.Provider != ManualProvider {
		b := MakeBracket(*p.Result)
		b.Stale = b.Stale || b.CheckedAt.After(now) || now.Sub(b.CheckedAt) >= EstimateAge
		if !b.Stale && b.TypicalMinor != nil {
			return &b
		}
		old = &b
	}
	if m := p.Manual; m != nil && m.Market == market && ValidAmount(m.AmountMinor) && !m.SetAt.After(now) && !m.SetAt.IsZero() {
		return &Bracket{Provider: ManualProvider, Market: market, Currency: info.currency, CheckedAt: m.SetAt,
			Confidence: Confidence(ManualProvider), LowMinor: &m.AmountMinor, TypicalMinor: &m.AmountMinor, HighMinor: &m.AmountMinor}
	}
	return old
}
