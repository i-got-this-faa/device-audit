package pricing

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestFirecrawlMarketLookupUsesRetailerStructuredOffersOnly(t *testing.T) {
	provider := NewFirecrawl("mock-only-key")
	page := func(url, product string, status int) map[string]any {
		return map[string]any{"url": url, "rawHtml": "<html><head><script type=\"application/ld+json\">" + product + "</script></head></html>",
			"metadata": map[string]any{"sourceURL": url, "statusCode": status}}
	}
	const good = `{"@graph":[{"@type":"Product","mpn":"ABC-123","brand":{"name":"Dell"},"name":"Dell fan","offers":[
		{"@type":"AggregateOffer","lowPrice":"1","priceCurrency":"INR"},
		{"@type":"Offer","price":"5","priceCurrency":"USD"},
		{"@type":"Offer","price":1499.5,"priceCurrency":"INR","availability":"https://schema.org/InStock","url":"https://unrelated.example/"}]}]}`
	provider.client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var sent map[string]any
		if err := json.NewDecoder(req.Body).Decode(&sent); err != nil {
			t.Fatal(err)
		}
		if req.Method != http.MethodPost || req.URL.String() != firecrawlURL || req.Header.Get("Authorization") != "Bearer mock-only-key" ||
			sent["query"] != `Dell "ABC-123" price INR` || sent["country"] != "IN" || sent["location"] != "India" || sent["limit"] != float64(4) ||
			sent["scrapeOptions"].(map[string]any)["formats"].([]any)[0] != "rawHtml" {
			t.Fatal("unexpected provider request")
		}
		rows := []any{
			page("https://seller.example/offer", good, 200),
			page("https://seller.example/mismatch", strings.ReplaceAll(good, "ABC-123", "ABC-1234"), 200),
			page("https://seller.example/wrong-brand", strings.ReplaceAll(good, "\"Dell\"", "\"Other\""), 200),
			page("https://seller.example/error", good, 404),
		}
		raw, err := json.Marshal(map[string]any{"success": true, "data": map[string]any{"web": rows}})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})
	got, err := provider.Lookup(context.Background(), PublicPart{"Dell", "ABC-123"}, "IN")
	if err != nil || got.Provider != "firecrawl" || got.Currency != "INR" || len(got.Leads) != 1 {
		t.Fatalf("lookup = %+v, %v", got, err)
	}
	lead := got.Leads[0]
	if lead.Title != "Dell fan" || lead.URL != "https://seller.example/offer" || lead.PriceMinor != 149950 ||
		lead.Availability != "reported_in_stock" || lead.Match != "retailer_part_number" {
		t.Fatalf("lead = %+v", lead)
	}
}

func TestFirecrawlDoesNotFollowRedirects(t *testing.T) {
	provider := NewFirecrawl("mock-only-key")
	calls := 0
	provider.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 302, Body: io.NopCloser(strings.NewReader("")),
			Header: http.Header{"Location": {"https://unrelated.example/"}}}, nil
	})
	if _, err := provider.Lookup(context.Background(), PublicPart{"Dell", "ABC-123"}, "IN"); err != ErrUnavailable || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestProviderSelection(t *testing.T) {
	p, err := NewProvider("", "test-key")
	if _, ok := p.(*Shopping); !ok || err != nil {
		t.Fatalf("default = %T, %v", p, err)
	}
	p, err = NewProvider("firecrawl", "test-key")
	if _, ok := p.(*Firecrawl); !ok || err != nil {
		t.Fatalf("firecrawl = %T, %v", p, err)
	}
	if p, err := NewProvider("unsupported-secret", "test-key"); p != nil || err == nil || strings.Contains(err.Error(), "unsupported-secret") {
		t.Fatal("unsupported provider must fail without echoing configuration")
	}
	if p, err := NewProvider("firecrawl", " "); p != nil || err == nil {
		t.Fatal("Firecrawl must not be enabled without a key")
	}
}
