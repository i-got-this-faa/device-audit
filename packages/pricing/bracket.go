package pricing

import (
	"regexp"
	"slices"
	"time"
)

// Confidence says how many independent listings back a bracket.
type Confidence string

const (
	// ConfidenceHigh: at least three listings remain after filtering.
	ConfidenceHigh Confidence = "high"
	// ConfidenceMedium: two listings remain; the bracket is their range.
	ConfidenceMedium Confidence = "medium"
	// ConfidenceLow: one listing; low, typical and high are that price.
	ConfidenceLow Confidence = "low"
	// ConfidenceUnpriced: nothing usable; every price field is null.
	ConfidenceUnpriced Confidence = "unpriced"
)

// Bracket is an indicative retail part price range from public listings. It
// excludes labour, tax, shipping and contract pricing, and it is not a quote.
// Prices are in minor units of Currency and are nil when unpriced.
type Bracket struct {
	Provider     string     `json:"provider"`
	Market       string     `json:"market"`
	Currency     string     `json:"currency"`
	CheckedAt    time.Time  `json:"checked_at"`
	Stale        bool       `json:"stale"`
	Confidence   Confidence `json:"confidence"`
	LowMinor     *int64     `json:"low_minor"`
	TypicalMinor *int64     `json:"typical_minor"`
	HighMinor    *int64     `json:"high_minor"`
	// Condition is "new" when only new listings were used, otherwise
	// "new_or_refurbished".
	Condition     string `json:"condition"`
	ListingsUsed  int    `json:"listings_used"`
	ListingsTotal int    `json:"listings_total"`
}

// Titles that sell something other than the part itself: accessories,
// spares for the part, multi-packs and parts-only units.
var notThePart = regexp.MustCompile(`(?i)\b(case|caddy|cable|adapter|heatsink|heat sink|screws?|bracket|sticker|enclosure|sleeve|cover|for parts|not working|broken|faulty|untested|lot of|bundle|\d+\s*x\s|pack of \d+)\b`)

// MakeBracket turns point-in-time listings into a low/typical/high bracket.
// It drops accessory titles, keeps new listings when there are at least two
// of them, removes outliers below 0.35x or above 3x the median, then reports
// the 25th, 50th and 75th percentiles. With fewer than three listings it
// reports what exists and lowers the confidence instead of inventing a range.
func MakeBracket(result SearchResult) Bracket {
	b := Bracket{Provider: result.Provider, Market: result.Market, Currency: result.Currency,
		CheckedAt: result.CheckedAt, Stale: result.Stale, Confidence: ConfidenceUnpriced,
		Condition: "new_or_refurbished", ListingsTotal: len(result.Leads)}
	var eligible, fresh []int64
	for _, lead := range result.Leads {
		if lead.PriceMinor <= 0 || lead.Currency != result.Currency || lead.Condition == "used" || notThePart.MatchString(lead.Title) {
			continue
		}
		eligible = append(eligible, lead.PriceMinor)
		if lead.Condition == "new" {
			fresh = append(fresh, lead.PriceMinor)
		}
	}
	if len(fresh) >= 2 {
		eligible, b.Condition = fresh, "new"
	}
	prices := withoutOutliers(eligible)
	b.ListingsUsed = len(prices)
	switch {
	case len(prices) == 0:
		return b
	case len(prices) == 1:
		b.Confidence = ConfidenceLow
		b.LowMinor, b.TypicalMinor, b.HighMinor = ptr(prices[0]), ptr(prices[0]), ptr(prices[0])
	case len(prices) == 2:
		b.Confidence = ConfidenceMedium
		b.LowMinor, b.TypicalMinor, b.HighMinor = ptr(prices[0]), ptr((prices[0]+prices[1])/2), ptr(prices[1])
	default:
		b.Confidence = ConfidenceHigh
		b.LowMinor, b.TypicalMinor, b.HighMinor = ptr(percentile(prices, 25)), ptr(percentile(prices, 50)), ptr(percentile(prices, 75))
	}
	return b
}

// withoutOutliers returns the sorted prices within [0.35, 3] times the
// median. Two or fewer prices have no meaningful median and are kept.
func withoutOutliers(prices []int64) []int64 {
	sorted := slices.Clone(prices)
	slices.Sort(sorted)
	if len(sorted) <= 2 {
		return sorted
	}
	median := percentile(sorted, 50)
	kept := sorted[:0:0]
	for _, p := range sorted {
		// Integer comparisons avoid float rounding: 0.35m <= p <= 3m.
		if p*100 >= median*35 && p <= median*3 {
			kept = append(kept, p)
		}
	}
	return kept
}

// percentile interpolates linearly between the closest ranks of sorted prices.
func percentile(sorted []int64, pct int) int64 {
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := pct * (len(sorted) - 1)
	lower := rank / 100
	frac := int64(rank % 100)
	if lower+1 >= len(sorted) {
		return sorted[lower]
	}
	return sorted[lower] + (sorted[lower+1]-sorted[lower])*frac/100
}

func ptr(v int64) *int64 { return &v }
