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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestShoppingPublicLookup(t *testing.T) {
	provider := NewShopping("test-key")
	provider.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		query := r.URL.Query()
		if r.URL.Host != "serpapi.com" || r.URL.Path != "/search.json" || query.Get("q") != "Dell ABC-123" ||
			query.Get("api_key") != "test-key" || query.Get("gl") != "in" || query.Get("engine") != "google_shopping" {
			t.Fatalf("unexpected API call: %s", r.URL.Host)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"shopping_results":[
			{"title":"Dell ABC-1234","source":"Mismatch","link":"https://example.com/other-part","price":"₹30","extracted_price":30},
			{"title":"Dell ABC-123","source":"Seller A","link":"https://example.com/part#offers","price":"₹1,500.50","extracted_price":1500.50},
			{"title":"Dell ABC-123","source":"Seller A","link":"https://example.com/part","price":"₹1,500.50","extracted_price":1500.50},
			{"title":"Dell ABC-123","source":"Wrong currency","link":"https://example.com/wrong-market","price":"US$40","extracted_price":40},
			{"title":"Dell ABC-123","source":"Unsafe URL","link":"javascript:alert(1)","price":"₹25","extracted_price":25},
			{"title":"Dell ABC-123","source":"Missing price","link":"https://example.com/missing","price":"₹50"},
			{"title":"Dell ABC-123","source":"Seller B","product_link":"https://example.org/result","price":"INR 900","extracted_price":900}
		]}`))}, nil
	})
	got, err := provider.Lookup(context.Background(), PublicPart{"Dell", "ABC-123"}, "IN")
	if err != nil || got.Currency != "INR" || time.Since(got.CheckedAt) > time.Minute || len(got.Leads) != 2 ||
		got.Leads[0].PriceMinor != 90000 || got.Leads[1].PriceMinor != 150050 || got.Leads[1].URL != "https://example.com/part" {
		t.Fatalf("unexpected lookup: %+v, %v", got, err)
	}
}

func TestShoppingRefusesUnconfiguredMarketAndBadInputs(t *testing.T) {
	provider := NewShopping("")
	for _, c := range []struct {
		part   PublicPart
		market string
		want   error
	}{
		{PublicPart{"Dell", ""}, "IN", ErrInvalidPart},
		{PublicPart{"Dell", "ABC-123"}, "XX", ErrMarket},
		{PublicPart{"Dell", "ABC-123"}, "IN", ErrUnavailable},
	} {
		if _, err := provider.Lookup(context.Background(), c.part, c.market); !errors.Is(err, c.want) {
			t.Fatalf("got %v, want %v", err, c.want)
		}
	}
}

func TestShoppingFailureDoesNotExposeSecretsOrFollowRedirect(t *testing.T) {
	provider := NewShopping("test-key")
	n := 0
	provider.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		n++
		return &http.Response{StatusCode: 302, Body: io.NopCloser(strings.NewReader("")),
			Header: http.Header{"Location": {"https://example.com/?api_key=test-key"}}}, nil
	})
	_, err := provider.Lookup(context.Background(), PublicPart{"Dell", "ABC-123"}, "IN")
	if n != 1 || err != ErrUnavailable {
		t.Fatalf("calls: %d, error: %v", n, err)
	}
}

func TestMarketCurrencyRejectsAmbiguousDollars(t *testing.T) {
	for _, price := range []string{"CA$34", "34 CA$", "A$420", "$", "34 CAD"} {
		if showsMarketCurrency(price, markets["US"].prefixes) {
			t.Fatalf("wrong currency accepted: %q", price)
		}
	}
}
