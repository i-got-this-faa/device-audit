package pricing

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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

func TestProviderReadiness(t *testing.T) {
	for _, source := range []struct{ name, success, empty string }{
		{"serpapi", `{"shopping_results":[{"title":"Dell ABC-123","source":"Seller","link":"https://example.com/item","price":"$25","extracted_price":25}]}`, `{"shopping_results":[]}`},
		{"ebay", `{"itemSummaries":[{"title":"Dell ABC-123","itemWebUrl":"https://www.ebay.com/itm/1","price":{"currency":"USD","value":"25"},"seller":{"username":"seller"}}]}`, `{"total":0}`},
		{"firecrawl", `{"success":true,"data":{"web":[{"url":"https://seller.example/offer","metadata":{"statusCode":200},"rawHtml":"<script type='application/ld+json'>{\"@type\":\"Product\",\"mpn\":\"ABC-123\",\"name\":\"Dell fan\",\"brand\":\"Dell\",\"offers\":{\"@type\":\"Offer\",\"price\":25,\"priceCurrency\":\"USD\"}}</script>"}]}}`, `{"success":true,"data":{"web":[]}}`},
	} {
		for _, tc := range []struct {
			name         string
			code         int
			body, reason string
		}{
			{"success", 200, source.success, ""},
			{"key", 401, `{"error":"Invalid API key"}`, "bad_key"},
			{"quota", 429, `{"error":"Search limit exceeded"}`, "quota"},
			{"empty", 200, source.empty, ""},
			{"shape", 200, `{"products":[]}`, "response_shape"},
			{"network", 0, "", "network"},
		} {
			t.Run(source.name+"/"+tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/token" {
						io.WriteString(w, `{"access_token":"fixture","expires_in":7200}`)
						return
					}
					if tc.code == 0 {
						panic(http.ErrAbortHandler)
					}
					w.WriteHeader(tc.code)
					io.WriteString(w, tc.body)
				}))
				defer srv.Close()
				local := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					req := r.Clone(r.Context())
					req.URL.Scheme = "http"
					req.URL.Host = srv.Listener.Addr().String()
					return http.DefaultTransport.RoundTrip(req)
				})
				var provider Provider
				switch source.name {
				case "serpapi":
					p := NewShopping("fixture")
					p.client.Transport = local
					provider = p
				case "firecrawl":
					p := NewFirecrawl("fixture")
					p.client.Transport = local
					provider = p
				case "ebay":
					p := NewEBay("fixture:fixture")
					p.tokenURL = srv.URL + "/token"
					p.searchURL = srv.URL + "/search"
					provider = p
				}
				c := NewCatalogue(provider, nil)
				_, err := c.Lookup(context.Background(), PublicPart{"Dell", "ABC-123"}, "US", false)
				reason, success := c.Readiness()
				if reason != tc.reason || success.IsZero() != (tc.reason != "") || (err != nil) != (tc.reason != "") {
					t.Fatalf("unexpected outcome %q", reason)
				}
			})
		}
	}
}

// One part, market or caller must not change the readiness every admin sees.
func TestReadinessIgnoresPerRequestOutcomes(t *testing.T) {
	provider := &stubProvider{err: errKey}
	c := NewCatalogue(provider, nil)
	part := PublicPart{"Dell", "ABC-123"}
	if _, err := c.Lookup(context.Background(), part, "US", true); !errors.Is(err, errKey) {
		t.Fatalf("lookup error = %v", err)
	}
	provider.err = ErrMarket
	if _, err := c.Lookup(context.Background(), part, "IN", true); !errors.Is(err, ErrMarket) {
		t.Fatalf("market error = %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	provider.err = context.Canceled
	if _, err := c.Lookup(canceled, part, "US", true); err == nil {
		t.Fatal("canceled lookup succeeded")
	}
	if reason, success := c.Readiness(); reason != "bad_key" || !success.IsZero() {
		t.Fatalf("readiness after per-request outcomes = %q %v", reason, success)
	}
	provider.err, provider.result = nil, SearchResult{Provider: "serpapi", Currency: "USD", Leads: []Lead{}}
	if _, err := c.Lookup(context.Background(), part, "US", true); err != nil {
		t.Fatalf("empty lookup error = %v", err)
	}
	if reason, success := c.Readiness(); reason != "" || success.IsZero() {
		t.Fatalf("readiness after a valid empty answer = %q %v", reason, success)
	}
}
