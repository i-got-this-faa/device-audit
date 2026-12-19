package pricing

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func fakeEBay(t *testing.T, items string) (*EBay, *atomic.Int32) {
	t.Helper()
	var tokens atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if id, secret, ok := r.BasicAuth(); !ok || id != "app-id" || secret != "app-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			tokens.Add(1)
			_, _ = w.Write([]byte(`{"access_token":"t0k","expires_in":7200}`))
		case "/search":
			q := r.URL.Query()
			if r.Header.Get("Authorization") != "Bearer t0k" || r.Header.Get("X-EBAY-C-MARKETPLACE-ID") != "EBAY_US" ||
				q.Get("q") != "Kingston KVR32S22S8/16" || !strings.Contains(q.Get("filter"), "priceCurrency:USD") ||
				strings.Contains(q.Get("filter"), "3000") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"itemSummaries":` + items + `}`))
		}
	}))
	t.Cleanup(server.Close)
	e := NewEBay("app-id:app-secret")
	e.tokenURL, e.searchURL, e.client = server.URL+"/token", server.URL+"/search", server.Client()
	return e, &tokens
}

func TestEBayLookupParsesConditionsAndReusesToken(t *testing.T) {
	e, tokens := fakeEBay(t, `[
		{"title":"Kingston KVR32S22S8/16 16GB DDR4","conditionId":"1000","itemWebUrl":"https://www.ebay.com/itm/1","price":{"value":"41.50","currency":"USD"},"seller":{"username":"memshop"}},
		{"title":"Kingston KVR32S22S8/16 refurbished","conditionId":"2500","itemWebUrl":"https://www.ebay.com/itm/2","price":{"value":"30.00","currency":"USD"}},
		{"title":"Kingston KVR32S22S8/8 8GB","conditionId":"1000","itemWebUrl":"https://www.ebay.com/itm/3","price":{"value":"20.00","currency":"USD"}},
		{"title":"Kingston KVR32S22S8/16","conditionId":"1000","itemWebUrl":"https://www.ebay.com/itm/4","price":{"value":"38.00","currency":"GBP"}}
	]`)
	part := PublicPart{Manufacturer: "Kingston", PartNumber: "KVR32S22S8/16"}
	for range 2 {
		result, err := e.Lookup(context.Background(), part, "US")
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Leads) != 2 || result.Leads[0].PriceMinor != 3000 || result.Leads[0].Condition != "refurbished" ||
			result.Leads[1].Condition != "new" || result.Leads[1].Seller != "eBay seller memshop" || result.Provider != "ebay" {
			t.Fatalf("leads: %+v", result.Leads)
		}
	}
	if tokens.Load() != 1 {
		t.Fatalf("token requests: %d", tokens.Load())
	}
}

func TestEBayRejectsUnsupportedMarketAndMissingKeyset(t *testing.T) {
	e, _ := fakeEBay(t, `[]`)
	if _, err := e.Lookup(context.Background(), PublicPart{Manufacturer: "Kingston", PartNumber: "KVR32S22S8/16"}, "IN"); !errors.Is(err, ErrMarket) {
		t.Fatalf("India market: %v", err)
	}
	if _, err := NewProvider("ebay", "only-an-id"); err == nil || !strings.Contains(err.Error(), "client_id:client_secret") {
		t.Fatalf("keyset format: %v", err)
	}
}

type stubProvider struct {
	result SearchResult
	err    error
	calls  int
}

func (s *stubProvider) Lookup(context.Context, PublicPart, string) (SearchResult, error) {
	s.calls++
	return s.result, s.err
}

func TestFallbackUsesSecondaryOnlyWhenPrimaryIsThinOrDown(t *testing.T) {
	part := PublicPart{Manufacturer: "Kingston", PartNumber: "KVR32S22S8/16"}
	rich := SearchResult{Provider: "serpapi", Leads: leads(1, 2, 3)}
	thin := SearchResult{Provider: "serpapi", Leads: leads(5)}
	second := SearchResult{Provider: "ebay", Leads: leads(4)}

	primary, secondary := &stubProvider{result: rich}, &stubProvider{result: second}
	if got, _ := (Fallback{primary, secondary}).Lookup(context.Background(), part, "US"); got.Provider != "serpapi" || secondary.calls != 0 {
		t.Fatalf("rich primary consulted fallback: %+v", got)
	}
	primary, secondary = &stubProvider{result: thin}, &stubProvider{result: second}
	got, _ := (Fallback{primary, secondary}).Lookup(context.Background(), part, "US")
	if got.Provider != "serpapi+ebay" || len(got.Leads) != 2 || got.Leads[0].PriceMinor != 4 {
		t.Fatalf("merged: %+v", got)
	}
	primary, secondary = &stubProvider{err: ErrUnavailable}, &stubProvider{result: second}
	if got, err := (Fallback{primary, secondary}).Lookup(context.Background(), part, "US"); err != nil || got.Provider != "ebay" {
		t.Fatalf("primary down: %+v %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	primary, secondary = &stubProvider{result: thin}, &stubProvider{result: second}
	if _, err := (Fallback{primary, secondary}).Lookup(ctx, part, "US"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation swallowed: %v", err)
	}
	dup := SearchResult{Provider: "ebay", Leads: append(leads(4), thin.Leads...)}
	dup.Leads[1].URL = "https://dup.example/1"
	thinWithURL := SearchResult{Provider: "serpapi", Leads: []Lead{{Title: "x", Currency: "USD", PriceMinor: 5, URL: "https://dup.example/1"}}}
	primary, secondary = &stubProvider{result: thinWithURL}, &stubProvider{result: dup}
	if got, _ := (Fallback{primary, secondary}).Lookup(context.Background(), part, "US"); len(got.Leads) != 2 {
		t.Fatalf("duplicate listing counted twice: %+v", got.Leads)
	}
	primary, secondary = &stubProvider{err: ErrInvalidPart}, &stubProvider{result: second}
	if _, err := (Fallback{primary, secondary}).Lookup(context.Background(), part, "US"); !errors.Is(err, ErrInvalidPart) || secondary.calls != 0 {
		t.Fatalf("invalid part reached fallback: %v", err)
	}
}
