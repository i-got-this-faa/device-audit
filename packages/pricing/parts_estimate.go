package pricing

import (
	"slices"
	"time"
)

// PartsEstimate covers replacement of inventoried components only. Low and
// High are nullable minor-unit subtotals when coverage is incomplete.
type PartsEstimate struct {
	Currency    string
	Low, High   *int64
	Providers   []string
	OldestCheck *time.Time
	Partial     bool
	Guidance    string
}

func MarketForCurrency(currency string) string {
	for code, market := range markets {
		if market.currency == currency {
			return code
		}
	}
	return ""
}

func NewPartsEstimate(market string) PartsEstimate {
	return PartsEstimate{Currency: markets[market].currency}
}

func (e *PartsEstimate) Missing(message string) {
	e.Partial = true
	if e.Guidance == "" {
		e.Guidance = message
	}
}

// AddDevice counts each installed unit, including repeated identical DIMMs.
// The catalogue's six-hour lookup cache is independent of EstimateAge.
func (e *PartsEstimate) AddDevice(parts []FleetPart, truncated bool, now time.Time) {
	var quantity int64
	for _, part := range parts {
		n := part.Quantity
		if n == 0 {
			n = 1
		}
		quantity += n
		if part.Result == nil {
			e.Missing("Look up missing prices in Part prices.")
			continue
		}
		b := MakeBracket(*part.Result)
		if b.Stale || b.CheckedAt.After(now) || now.Sub(b.CheckedAt) >= EstimateAge {
			e.Missing("Refresh outdated listings in Part prices.")
			continue
		}
		if b.Provider == "" || b.Currency != e.Currency || b.Market != MarketForCurrency(e.Currency) || b.LowMinor == nil || b.HighMinor == nil {
			e.Missing("Check listings for the selected market in Part prices.")
			continue
		}
		if e.Low == nil {
			e.Low, e.High = new(int64), new(int64)
		}
		*e.Low += n * *b.LowMinor
		*e.High += n * *b.HighMinor
		if !slices.Contains(e.Providers, b.Provider) {
			e.Providers = append(e.Providers, b.Provider)
		}
		if e.OldestCheck == nil || b.CheckedAt.Before(*e.OldestCheck) {
			e.OldestCheck = &b.CheckedAt
		}
	}
	if truncated {
		e.Missing("Review the truncated component inventory.")
	} else if len(parts) == 0 || quantity < parts[0].InventoryCount {
		e.Missing("Check unknown manufacturer or part numbers in inventory.")
	}
}
