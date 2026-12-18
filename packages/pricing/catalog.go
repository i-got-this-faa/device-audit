package pricing

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const cacheTTL = 6 * time.Hour

var ErrBusy = errors.New("part price lookup limit reached")

// Readiness reason values returned by Catalogue.Readiness on provider failure.
const (
	ReadinessBadKey        = "bad_key"
	ReadinessQuota         = "quota"
	ReadinessNetwork       = "network"
	ReadinessResponseShape = "response_shape"
)

// ReadinessReasons lists every non-empty provider failure reason Readiness can return.
var ReadinessReasons = []string{
	ReadinessBadKey,
	ReadinessQuota,
	ReadinessNetwork,
	ReadinessResponseShape,
}

// Endpoint error reason values returned by part-pricing API handlers.
const (
	ErrorUnsupportedMarket = "unsupported_market"
	ErrorInvalidPart       = "invalid_part"
	ErrorBusy              = "busy"
	ErrorDisabled          = "disabled"
	ErrorUnavailable       = "unavailable"
)

// ErrorReasons lists every non-readiness reason code emitted by part-pricing handlers.
var ErrorReasons = []string{
	ErrorUnsupportedMarket,
	ErrorInvalidPart,
	ErrorBusy,
	ErrorDisabled,
	ErrorUnavailable,
}

// AllMarkets lists every market code supported by the pricing package in display order.
var AllMarkets = []string{"IN", "US", "GB", "DE"}

// MarketProvider is optionally implemented by providers that support a subset of AllMarkets.
type MarketProvider interface {
	SupportedMarkets() []string
}

// ProviderMarkets returns the canonical list of market codes supported by p.
func ProviderMarkets(p Provider) []string {
	if p == nil {
		return nil
	}
	mp, ok := p.(MarketProvider)
	if !ok {
		return append([]string(nil), AllMarkets...)
	}
	raw := mp.SupportedMarkets()
	allowed := make(map[string]bool, len(raw))
	for _, code := range raw {
		allowed[code] = true
	}
	out := make([]string, 0, len(AllMarkets))
	for _, code := range AllMarkets {
		if allowed[code] {
			out = append(out, code)
		}
	}
	return out
}

// ReadinessReason classifies a provider failure into one of ReadinessReasons.
// It returns "" for nil or non-provider errors (ErrInvalidPart, ErrMarket, ErrBusy).
func ReadinessReason(err error) string {
	switch {
	case err == nil, errors.Is(err, ErrInvalidPart), errors.Is(err, ErrMarket), errors.Is(err, ErrBusy):
		return ""
	case errors.Is(err, ErrKey):
		return ReadinessBadKey
	case errors.Is(err, ErrQuota):
		return ReadinessQuota
	case errors.Is(err, ErrShape):
		return ReadinessResponseShape
	default:
		return ReadinessNetwork
	}
}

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

// Store keeps checked results across restarts, so the fleet parts view can
// show brackets without calling a provider again.
type Store interface {
	LoadPartPrice(ctx context.Context, part PublicPart, market string) (SearchResult, bool, error)
	SavePartPrice(ctx context.Context, part PublicPart, market string, result SearchResult) error
}

// Catalogue caches successful market lookups for six hours. Refreshes are
// explicit, and a failed refresh does not erase a previously checked result.
// With a Store, results also survive restarts.
type Catalogue struct {
	provider    Provider
	store       Store
	mu          sync.Mutex
	entries     map[lookupKey]SearchResult
	flight      map[lookupKey]bool
	window      time.Time
	starts      int
	reason      string
	lastSuccess time.Time
	now         func() time.Time
}

type lookupKey struct{ maker, part, market string }

// NewCatalogue wraps a provider; store may be nil for an in-memory cache.
func NewCatalogue(p Provider, store Store) *Catalogue {
	return &Catalogue{provider: p, store: store, entries: make(map[lookupKey]SearchResult), flight: make(map[lookupKey]bool), now: time.Now}
}

// Stored returns the last saved result without calling the provider.
func (c *Catalogue) Stored(ctx context.Context, part PublicPart, market string) (SearchResult, bool, error) {
	if c == nil || c.store == nil {
		return SearchResult{}, false, nil
	}
	return c.store.LoadPartPrice(ctx, normalizedPart(part), market)
}

func normalizedPart(part PublicPart) PublicPart {
	return PublicPart{Manufacturer: strings.TrimSpace(part.Manufacturer), PartNumber: strings.TrimSpace(part.PartNumber)}
}

func (c *Catalogue) Lookup(ctx context.Context, part PublicPart, market string, refresh bool) (SearchResult, error) {
	return c.lookup(ctx, part, market, refresh, nil)
}

func (c *Catalogue) lookup(ctx context.Context, part PublicPart, market string, refresh bool, scheduled Provider) (SearchResult, error) {
	if c == nil || c.provider == nil {
		return SearchResult{}, ErrUnavailable
	}
	part = normalizedPart(part)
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
	if !found && c.store != nil {
		c.mu.Unlock()
		stored, ok, err := c.store.LoadPartPrice(ctx, part, market)
		c.mu.Lock()
		// An unreadable store only costs a fresh lookup.
		if err == nil && ok {
			hit, found = stored, true
		}
	}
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
	provider := c.provider
	if scheduled != nil {
		provider = scheduled
	}
	result, err := provider.Lookup(ctx, part, market)
	c.mu.Lock()
	delete(c.flight, key)
	// Readiness tracks provider health only. One unlisted part, a market the
	// provider does not cover, or a caller that went away says nothing about
	// the key, quota or network, so those outcomes leave readiness unchanged.
	switch {
	case ctx.Err() != nil, errors.Is(err, ErrMarket), errors.Is(err, errBudget), errors.Is(err, errLedger):
	case errors.Is(err, ErrKey):
		c.reason = ReadinessBadKey
	case errors.Is(err, ErrQuota):
		c.reason = ReadinessQuota
	case errors.Is(err, ErrShape):
		c.reason = ReadinessResponseShape
	case err != nil:
		c.reason = ReadinessNetwork
	default:
		// A valid empty answer still proves the key, quota and network work.
		c.reason = ""
		c.lastSuccess = c.now().UTC()
	}
	if err != nil {
		c.mu.Unlock()
		if scheduled == nil && found && ctx.Err() == nil && errors.Is(err, ErrUnavailable) {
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
	c.mu.Unlock()
	// Save outside the lock so a slow database does not block cache hits.
	// A failed save keeps the in-memory result; a restart looks it up again.
	if c.store != nil {
		_ = c.store.SavePartPrice(ctx, part, market, cloneResult(result))
	}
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

// Readiness describes completed provider calls in this process. Cache reads
// and stale fallback must not turn a failed refresh into a success.
func (c *Catalogue) Readiness() (string, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reason, c.lastSuccess
}

// SupportedMarkets returns the markets covered by the catalogue's provider.
func (c *Catalogue) SupportedMarkets() []string {
	if c == nil {
		return nil
	}
	return ProviderMarkets(c.provider)
}

// Provider failure sentinels wrapping ErrUnavailable for readiness classification.
var (
	ErrKey   = fmt.Errorf("%w: credentials rejected", ErrUnavailable)
	ErrQuota = fmt.Errorf("%w: quota exceeded", ErrUnavailable)
	ErrShape = fmt.Errorf("%w: unexpected response", ErrUnavailable)
)

func providerError(code int) error {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrKey
	case http.StatusPaymentRequired, http.StatusTooManyRequests:
		return ErrQuota
	default:
		return ErrUnavailable
	}
}
