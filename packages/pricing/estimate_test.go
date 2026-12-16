package pricing

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func lead(match, condition string, minor int64) Lead {
	return Lead{Match: match, Condition: condition, PriceMinor: minor, Currency: "INR", Availability: "unknown"}
}

func TestSummarizeFixtures(t *testing.T) {
	for _, c := range []struct {
		name          string
		leads         []Lead
		status, basis string
		compat        string
		low, high     int64
		offers        int
	}{
		{"exact single offer", []Lead{lead(MatchRetailerPartNumber, ConditionNew, 1500), lead(MatchListingTitle, ConditionUnknown, 900)},
			EstimateSourced, BasisSingleOffer, EstimateExact, 1500, 1500, 1},
		{"exact market range", []Lead{lead(MatchRetailerPartNumber, ConditionNew, 1500), lead(MatchRetailerPartNumber, ConditionUnknown, 2100)},
			EstimateSourced, BasisMarketRange, EstimateExact, 1500, 2100, 2},
		{"title matches are compatible alternatives", []Lead{lead(MatchListingTitle, ConditionUnknown, 900), lead(MatchListingTitle, ConditionUnknown, 1000)},
			EstimateSourced, BasisMarketRange, EstimateCompatible, 900, 1000, 2},
		{"used offers excluded when new exist", []Lead{lead(MatchRetailerPartNumber, ConditionUsed, 200), lead(MatchRetailerPartNumber, ConditionNew, 1500)},
			EstimateSourced, BasisSingleOffer, EstimateExact, 1500, 1500, 1},
		{"ambiguous compatibility", []Lead{lead(MatchListingTitle, ConditionUnknown, 500), lead(MatchListingTitle, ConditionUnknown, 4000)},
			EstimateAmbiguous, "", EstimateCompatible, 0, 0, 2},
		{"no offers", nil, EstimateNoOffers, "", "", 0, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := Summarize(c.leads, "INR")
			if got.Status != c.status || got.Basis != c.basis || got.Compatibility != c.compat || got.Offers != c.offers ||
				got.Currency != "INR" || strings.Join(got.Excludes, ",") != "labor,shipping,tax" {
				t.Fatalf("estimate = %+v", got)
			}
			if c.status == EstimateSourced {
				if got.LowMinor == nil || got.HighMinor == nil || *got.LowMinor != c.low || *got.HighMinor != c.high || got.Reason != "" {
					t.Fatalf("range = %+v", got)
				}
			} else if got.LowMinor != nil || got.HighMinor != nil || got.Reason == "" {
				t.Fatalf("non-sourced estimate must give a reason and no range: %+v", got)
			}
		})
	}
}

func TestCatalogueOutageWithoutCacheAndExpiry(t *testing.T) {
	p := NewShopping("mock-key")
	down := true
	p.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		if down {
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"shopping_results":[{"title":"Dell ABC-123","source":"Seller A","link":"https://example.com/part","price":"₹1,500","extracted_price":1500,"second_hand_condition":"refurbished"}]}`))}, nil
	})
	c := NewCatalogue(p, nil)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	c.now = func() time.Time { return now }
	if _, err := c.Lookup(context.Background(), PublicPart{"Dell", "ABC-123"}, "IN", false); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("outage without cache = %v", err)
	}
	down = false
	got, err := c.Lookup(context.Background(), PublicPart{"Dell", "ABC-123"}, "IN", false)
	if err != nil || !got.ExpiresAt.Equal(now.Add(6*time.Hour)) || got.Estimate.Status != EstimateSourced ||
		got.Estimate.Basis != BasisSingleOffer || got.Leads[0].Condition != ConditionRefurbished {
		t.Fatalf("lookup = %+v, %v", got, err)
	}
	*got.Estimate.LowMinor = 1
	again, _ := c.Lookup(context.Background(), PublicPart{"Dell", "ABC-123"}, "IN", false)
	if *again.Estimate.LowMinor != 150000 {
		t.Fatal("cached estimate was mutated through a returned pointer")
	}
}

func TestInventoryPartReasons(t *testing.T) {
	for _, c := range []struct{ maker, model, reason string }{
		{"Dell", "ABC-123", ""},
		{"", "ABC-123", PartReasonNoManufacturer},
		{"Dell", "  ", PartReasonNoModel},
		{"Samsung", "SSD 980 PRO 1TB", PartReasonNotPartNumber},
	} {
		part, reason := InventoryPart(c.maker, c.model)
		if reason != c.reason || (reason == "" && part != (PublicPart{c.maker, c.model})) || (reason != "" && part != (PublicPart{})) {
			t.Fatalf("InventoryPart(%q, %q) = %+v, %q", c.maker, c.model, part, reason)
		}
	}
}
