package pricing

import (
	"context"
	"errors"
	"time"
)

// FleetPart is a public part that enrolled devices report in their latest
// inventory, with the last stored lookup for one market, if any.
type FleetPart struct {
	PublicPart
	Type           string
	Model          string
	Manual         *ManualPrice
	Devices        int
	Quantity       int64
	InventoryCount int64
	Result         *SearchResult
}

// Lookuper is the catalogue lookup PriceFleetParts uses.
type Lookuper interface {
	Lookup(ctx context.Context, part PublicPart, market string, refresh bool) (SearchResult, error)
}

// ValidMarket reports whether market is one the providers can search.
func ValidMarket(market string) bool {
	_, ok := markets[market]
	return ok
}

// MaxFleetParts bounds the fleet parts view.
const MaxFleetParts = 500

// FleetParts lists up to MaxFleetParts searchable or manually priced parts,
// most common first, and reports whether more exist. It never calls a price
// provider.
type FleetParts interface {
	// An empty device selects the entire fleet.
	PartsForDevice(ctx context.Context, market, device string) ([]FleetPart, bool, error)
	FleetParts(ctx context.Context, market string) (parts []FleetPart, truncated bool, err error)
}

// Searchable reports whether a provider can be asked about part.
func Searchable(part PublicPart) bool {
	part = normalizedPart(part)
	return makerSyntax.MatchString(part.Manufacturer) && partSyntax.MatchString(part.PartNumber)
}

// NeedsPrice reports whether a provider lookup is due. Manual values do not
// suppress refreshes. Model-only keys are never sent to a provider.
func NeedsPrice(part FleetPart, now time.Time) bool {
	return Searchable(part.PublicPart) && (part.Result == nil || now.Sub(part.Result.CheckedAt) >= EstimateAge)
}

// EstimateAge is how long a stored market estimate is shown before the
// console offers to check it again.
const EstimateAge = 30 * 24 * time.Hour

// PriceBatch is the most parts one explicit "price fleet parts" action looks
// up. It stays under the catalogue's per-minute provider limit.
const PriceBatch = 6

// PriceFleetParts looks up parts that have no estimate or an outdated one,
// at most PriceBatch per call. It reports how many it priced and how many
// are left to check, also when it stops early: a busy catalogue or a
// provider error ends the batch and leaves the rest counted as remaining.
// Empty results use batch capacity but do not count as prices.
// A refresh that fell back to the old result does not count as priced.
func PriceFleetParts(ctx context.Context, c Lookuper, parts []FleetPart, market string, now time.Time) (priced, remaining int, err error) {
	stopped := false
	checked := 0
	for _, part := range parts {
		if !NeedsPrice(part, now) {
			continue
		}
		if stopped || checked >= PriceBatch {
			remaining++
			continue
		}
		result, lookupErr := c.Lookup(ctx, part.PublicPart, market, part.Result != nil)
		switch {
		case lookupErr == nil && !result.Stale:
			checked++
			if MakeBracket(result).TypicalMinor != nil {
				priced++
			}
		case lookupErr == nil:
			// A stale refresh fallback stops the batch without overwriting the error.
			remaining++
			stopped = true
		case errors.Is(lookupErr, ErrInvalidPart):
			// FleetParts lists only searchable parts; a provider can still refuse one.
		default:
			remaining++
			stopped = true
			if err == nil {
				err = lookupErr
			}
		}
	}
	return priced, remaining, err
}
