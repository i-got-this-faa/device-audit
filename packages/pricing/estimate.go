package pricing

import (
	"sort"
	"strings"
)

// Lead match kinds. A retailer match means the seller's own product data
// names the requested manufacturer and part number. A title match means
// only the listing title mentions the part number, so the offer may be a
// compatible alternative, a bundle, or a different product.
const (
	MatchRetailerPartNumber = "retailer_part_number"
	MatchListingTitle       = "title_mentions_part_number"
)

// Lead conditions as reported by the seller. Unknown means not stated.
const (
	ConditionNew         = "new"
	ConditionUsed        = "used"
	ConditionRefurbished = "refurbished"
	ConditionUnknown     = "unknown"
)

// Estimate statuses and bases.
const (
	EstimateSourced   = "sourced"
	EstimateAmbiguous = "ambiguous"
	EstimateNoOffers  = "no_offers"

	BasisSingleOffer = "single_offer"
	BasisMarketRange = "market_range"

	EstimateExact      = "exact_part_number"
	EstimateCompatible = "listing_title_only"
)

// ambiguousSpread is the highest/lowest price ratio above which comparable
// offers are reported as ambiguous instead of as a range. Wider spreads
// usually mean the listings are different products, bundles or kits.
const ambiguousSpread = 3

// Estimate summarises comparable leads. It is a listing price range, never
// an installed cost: labor, shipping and tax are always excluded.
type Estimate struct {
	Status        string   `json:"status"`
	Basis         string   `json:"basis,omitempty"`
	Compatibility string   `json:"compatibility,omitempty"`
	Currency      string   `json:"currency"`
	LowMinor      *int64   `json:"low_minor"`
	HighMinor     *int64   `json:"high_minor"`
	Offers        int      `json:"offers"`
	Excludes      []string `json:"excludes"`
	Reason        string   `json:"reason,omitempty"`
}

// Summarize prefers retailer-confirmed part matches over title matches, and
// new or unstated condition over used or refurbished offers. It does not
// mix tiers into one range.
func Summarize(leads []Lead, currency string) Estimate {
	est := Estimate{Currency: currency, Excludes: []string{"labor", "shipping", "tax"}}
	tier, compat := filterLeads(leads, func(l Lead) bool { return l.Match == MatchRetailerPartNumber }), EstimateExact
	if len(tier) == 0 {
		tier, compat = filterLeads(leads, func(l Lead) bool { return l.Match == MatchListingTitle }), EstimateCompatible
	}
	if fresh := filterLeads(tier, func(l Lead) bool { return l.Condition != ConditionUsed && l.Condition != ConditionRefurbished }); len(fresh) > 0 {
		tier = fresh
	}
	est.Offers = len(tier)
	if len(tier) == 0 {
		est.Status, est.Reason = EstimateNoOffers, "No listing in this market matched the part number."
		return est
	}
	est.Compatibility = compat
	prices := make([]int64, len(tier))
	for i, l := range tier {
		prices[i] = l.PriceMinor
	}
	sort.Slice(prices, func(i, j int) bool { return prices[i] < prices[j] })
	low, high := prices[0], prices[len(prices)-1]
	if high > low*ambiguousSpread {
		est.Status, est.Reason = EstimateAmbiguous, "Matching listings differ by more than 3x, so they may be different products, bundles or kits. Check the listings or use a supplier quote."
		return est
	}
	est.Status, est.LowMinor, est.HighMinor = EstimateSourced, &low, &high
	est.Basis = BasisMarketRange
	if len(tier) == 1 {
		est.Basis = BasisSingleOffer
	}
	return est
}

func filterLeads(leads []Lead, keep func(Lead) bool) []Lead {
	out := []Lead{}
	for _, l := range leads {
		if keep(l) {
			out = append(out, l)
		}
	}
	return out
}

func schemaCondition(value any) string {
	switch {
	case schemaType(value, "NewCondition"):
		return ConditionNew
	case schemaType(value, "RefurbishedCondition"):
		return ConditionRefurbished
	case schemaType(value, "UsedCondition"), schemaType(value, "DamagedCondition"):
		return ConditionUsed
	}
	return ConditionUnknown
}

// listingCondition reads a shopping result's second-hand marker. A missing
// marker does not prove the item is new.
func listingCondition(raw string) string {
	switch s := strings.ToLower(strings.TrimSpace(raw)); {
	case s == "":
		return ConditionUnknown
	case strings.Contains(s, "refurb"):
		return ConditionRefurbished
	default:
		return ConditionUsed
	}
}

// Reasons an inventory component cannot be sent to a price provider as-is.
const (
	PartReasonNoManufacturer = "no_manufacturer"
	PartReasonNoModel        = "no_model"
	PartReasonNotPartNumber  = "model_not_part_number"
)

// InventoryPart checks whether an inventory component's manufacturer and
// model look like a public manufacturer part number. It returns the part
// or a reason code. It reads only those two public strings: callers must
// not pass component IDs, serials or telemetry.
func InventoryPart(manufacturer, model string) (PublicPart, string) {
	manufacturer, model = strings.TrimSpace(manufacturer), strings.TrimSpace(model)
	switch {
	case model == "":
		return PublicPart{}, PartReasonNoModel
	case manufacturer == "" || !makerSyntax.MatchString(manufacturer):
		return PublicPart{}, PartReasonNoManufacturer
	case !partSyntax.MatchString(model):
		return PublicPart{}, PartReasonNotPartNumber
	}
	return PublicPart{Manufacturer: manufacturer, PartNumber: model}, ""
}
