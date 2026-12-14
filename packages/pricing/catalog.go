package pricing

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

const cacheTTL = 6 * time.Hour

var ErrBusy = errors.New("part price lookup limit reached")

// Provider reports public price leads only, never a procurement approval.
type Provider interface {
	Lookup(context.Context, PublicPart, string) (SearchResult, error)
}

func NewProvider(name, key string) (Provider, error) {
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("part-price enablement requires a server-side API key")
	}
	switch strings.TrimSpace(name) {
	case "", "serpapi":
		return NewShopping(key), nil
	case "firecrawl":
		return NewFirecrawl(key), nil
	case "ebay":
		if id, secret, ok := strings.Cut(strings.TrimSpace(key), ":"); !ok || id == "" || secret == "" {
			return nil, errors.New("the ebay provider key must be the application keyset as client_id:client_secret")
		}
		return NewEBay(key), nil
	default:
		return nil, errors.New("invalid part-price provider: choose serpapi, ebay or firecrawl")
	}
}

// Catalogue caches successful market lookups for six hours. Refreshes are
// explicit, and a failed refresh does not erase a previously checked result.
type Catalogue struct {
	provider Provider
	mu       sync.Mutex
	entries  map[lookupKey]SearchResult
	flight   map[lookupKey]bool
	window   time.Time
	starts   int
	now      func() time.Time
}

type lookupKey struct{ maker, part, market string }

func NewCatalogue(p Provider) *Catalogue {
	return &Catalogue{provider: p, entries: make(map[lookupKey]SearchResult), flight: make(map[lookupKey]bool), now: time.Now}
}

func (c *Catalogue) Lookup(ctx context.Context, part PublicPart, market string, refresh bool) (SearchResult, error) {
	if c == nil || c.provider == nil {
		return SearchResult{}, ErrUnavailable
	}
	part.Manufacturer, part.PartNumber = strings.TrimSpace(part.Manufacturer), strings.TrimSpace(part.PartNumber)
	if !makerSyntax.MatchString(part.Manufacturer) || !partSyntax.MatchString(part.PartNumber) {
		return SearchResult{}, ErrInvalidPart
	}
	if _, ok := markets[market]; !ok {
		return SearchResult{}, ErrMarket
	}
	key := lookupKey{strings.ToUpper(part.Manufacturer), strings.ToUpper(part.PartNumber), market}
	c.mu.Lock()
	now := c.now()
	hit, found := c.entries[key]
	if found && !refresh && now.Before(hit.ExpiresAt) {
		c.mu.Unlock()
		return cloneResult(hit), nil
	}
	if c.window.IsZero() || now.Sub(c.window) >= time.Minute {
		c.window, c.starts = now, 0
	}
	if c.flight[key] || len(c.flight) >= 3 || c.starts >= 12 {
		c.mu.Unlock()
		return SearchResult{}, ErrBusy
	}
	c.flight[key] = true
	c.starts++
	c.mu.Unlock()
	result, err := c.provider.Lookup(ctx, part, market)
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.flight, key)
	if err != nil {
		if found && ctx.Err() == nil && errors.Is(err, ErrUnavailable) {
			hit.Stale = true
			return cloneResult(hit), nil
		}
		return SearchResult{}, err
	}
	result.CheckedAt = c.now().UTC()
	result.ExpiresAt = result.CheckedAt.Add(cacheTTL)
	result.Estimate = Summarize(result.Leads, result.Currency)
	if _, exists := c.entries[key]; !exists && len(c.entries) >= 256 {
		var oldest lookupKey
		var oldestTime time.Time
		for k, r := range c.entries {
			if oldestTime.IsZero() || r.CheckedAt.Before(oldestTime) {
				oldest, oldestTime = k, r.CheckedAt
			}
		}
		delete(c.entries, oldest)
	}
	c.entries[key] = cloneResult(result)
	return result, nil
}

func cloneResult(result SearchResult) SearchResult {
	result.Leads = append([]Lead{}, result.Leads...)
	result.Estimate.Excludes = append([]string{}, result.Estimate.Excludes...)
	if result.Estimate.LowMinor != nil {
		low, high := *result.Estimate.LowMinor, *result.Estimate.HighMinor
		result.Estimate.LowMinor, result.Estimate.HighMinor = &low, &high
	}
	return result
}
