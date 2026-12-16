package pricing

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPriceFleetPartsSkipsFreshAndBoundsTheBatch(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	fresh := &SearchResult{CheckedAt: now.Add(-24 * time.Hour)}
	old := &SearchResult{CheckedAt: now.Add(-EstimateAge - time.Hour)}
	parts := []FleetPart{{PublicPart: PublicPart{"Kingston", "KVR32S22S8/16"}, Result: fresh}}
	for _, mpn := range []string{"AAA-1", "AAB-2", "AAC-3", "AAD-4", "AAE-5", "AAF-6", "AAG-7"} {
		parts = append(parts, FleetPart{PublicPart: PublicPart{"Samsung", mpn}})
	}
	parts = append(parts, FleetPart{PublicPart: PublicPart{"Crucial", "CT500P3SSD8"}, Result: old})
	provider := &stubProvider{result: SearchResult{Provider: "ebay", Currency: "USD", Leads: leads(4)}}
	c := NewCatalogue(provider, nil)
	c.now = func() time.Time { return now }
	priced, remaining, err := PriceFleetParts(context.Background(), c, parts, "US", now)
	if err != nil || priced != PriceBatch || remaining != 2 || provider.calls != PriceBatch {
		t.Fatalf("priced=%d remaining=%d calls=%d err=%v", priced, remaining, provider.calls, err)
	}
}

type scriptedProvider struct {
	results []SearchResult
	errs    []error
	calls   int
}

func (s *scriptedProvider) Lookup(context.Context, PublicPart, string) (SearchResult, error) {
	i := s.calls
	s.calls++
	return s.results[i], s.errs[i]
}

// A provider failure mid-batch must not make the rest look finished.
func TestPriceFleetPartsCountsTheRestWhenAProviderFails(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var parts []FleetPart
	for _, mpn := range []string{"AAA-1", "AAB-2", "AAC-3", "AAD-4"} {
		parts = append(parts, FleetPart{PublicPart: PublicPart{"Samsung", mpn}})
	}
	ok := SearchResult{Provider: "ebay", Currency: "USD", Leads: leads(4)}
	provider := &scriptedProvider{results: []SearchResult{ok, {}}, errs: []error{nil, errors.New("provider returned 500")}}
	c := NewCatalogue(provider, nil)
	priced, remaining, err := PriceFleetParts(context.Background(), c, parts, "US", now)
	if priced != 1 || remaining != 3 || err == nil || provider.calls != 2 {
		t.Fatalf("priced=%d remaining=%d calls=%d err=%v", priced, remaining, provider.calls, err)
	}
}

// eBay has no India site; the secondary provider covers it.
func TestFallbackTriesSecondaryForAnUncoveredMarket(t *testing.T) {
	second := SearchResult{Provider: "serpapi", Leads: leads(4)}
	got, err := (Fallback{&stubProvider{err: ErrMarket}, &stubProvider{result: second}}).Lookup(context.Background(), PublicPart{"Kingston", "KVR32S22S8/16"}, "IN")
	if err != nil || got.Provider != "serpapi" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := (Fallback{&stubProvider{err: ErrMarket}, &stubProvider{err: ErrMarket}}).Lookup(context.Background(), PublicPart{"Kingston", "KVR32S22S8/16"}, "IN"); !errors.Is(err, ErrMarket) {
		t.Fatalf("both uncovered: %v", err)
	}
}

func TestEmptyListingsUseBatchCapacityWithoutCountingAsPrices(t *testing.T) {
	provider := &stubProvider{result: SearchResult{Provider: "serpapi", Currency: "USD", Leads: []Lead{}}}
	parts := make([]FleetPart, PriceBatch+1)
	for i := range parts {
		parts[i].PublicPart = PublicPart{"Kingston", "KVR32S22S8/" + string(rune('1'+i))}
	}
	priced, remaining, err := PriceFleetParts(context.Background(), NewCatalogue(provider, nil), parts, "US", time.Now())
	if err != nil || priced != 0 || remaining != 1 || provider.calls != PriceBatch {
		t.Fatalf("priced=%d remaining=%d calls=%d err=%v", priced, remaining, provider.calls, err)
	}
}
