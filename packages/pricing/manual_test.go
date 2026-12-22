package pricing

import (
	"context"
	"testing"
	"time"
)

func TestManualMarketAndLookupIsolation(t *testing.T) {
	now := time.Now()
	p := FleetPart{PublicPart: PublicPart{Manufacturer: "ACME"}, Type: "memory", Model: "series", Quantity: 2, Manual: &ManualPrice{Market: "IN", AmountMinor: 2000, SetAt: now}}
	if p.Estimate("US", now) != nil || p.Estimate("IN", now.Add(-time.Minute)) != nil {
		t.Fatal("manual price escaped market or date")
	}
	estimate := NewPartsEstimate("IN")
	estimate.AddDevice([]FleetPart{p}, false, now)
	if estimate.Low == nil || *estimate.Low != 4000 || estimate.Partial {
		t.Fatal(estimate)
	}
	provider := &stubProvider{}
	catalog := NewCatalogue(provider, nil)
	store := &scheduleFixture{parts: []FleetPart{p}}
	NewSchedule(catalog, store, "IN", 10).Tick(context.Background())
	_, remaining, err := PriceFleetParts(context.Background(), catalog, store.parts, "IN", now)
	if err != nil || remaining != 0 || provider.calls != 0 || store.used != 0 {
		t.Fatal("model-only price reached a provider")
	}
}
