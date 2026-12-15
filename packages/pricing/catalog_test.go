package pricing

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCatalogueCacheAndStaleFallback(t *testing.T) {
	p := NewShopping("mock-key")
	calls := 0
	p.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		if calls > 1 {
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"shopping_results":[{"title":"Dell ABC-123","source":"Seller A","link":"https://example.com/part","price":"₹1,500","extracted_price":1500}]}`))}, nil
	})
	c := NewCatalogue(p)
	now := time.Now()
	c.now = func() time.Time { return now }
	part := PublicPart{"Dell", "ABC-123"}
	first, err := c.Lookup(context.Background(), part, "IN", false)
	if err != nil || len(first.Leads) != 1 || first.Stale {
		t.Fatalf("initial lookup: %+v %v", first, err)
	}
	first.Leads[0].Title = "mutated by caller"
	cached, err := c.Lookup(context.Background(), PublicPart{"dell", "abc-123"}, "IN", false)
	if err != nil || calls != 1 || cached.Leads[0].Title != "Dell ABC-123" {
		t.Fatalf("not cached: %+v %v", cached, err)
	}
	stale, err := c.Lookup(context.Background(), part, "IN", true)
	if err != nil || calls != 2 || !stale.Stale || !stale.CheckedAt.Equal(now) || stale.Estimate.Status != EstimateSourced || !stale.ExpiresAt.Equal(now.Add(6*time.Hour)) {
		t.Fatalf("refresh fallback: %+v %v", stale, err)
	}
	now = now.Add(7 * time.Hour)
	stale, err = c.Lookup(context.Background(), part, "IN", false)
	if err != nil || calls != 3 || !stale.Stale {
		t.Fatalf("outdated cache did not refresh: %+v %v", stale, err)
	}
}
