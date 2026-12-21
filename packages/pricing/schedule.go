package pricing

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

type ScheduleStatus struct {
	Enabled     bool       `json:"enabled"`
	Market      string     `json:"market"`
	State       string     `json:"state"`
	DailyUsed   int        `json:"daily_used"`
	DailyBudget int        `json:"daily_budget"`
	LastRunAt   *time.Time `json:"last_run_at"`
	LastReason  string     `json:"last_reason"`
}

type ScheduleStore interface {
	FleetParts
	ReservePriceAttempt(context.Context, int) (bool, error)
	PriceAttempts(context.Context) (int, error)
}

var (
	errBudget = errors.New("scheduled price budget exhausted")
	errLedger = errors.New("scheduled price ledger unavailable")
)

type meteredProvider struct {
	manual bool
	Provider
	store ScheduleStore
	limit int
}

func (p meteredProvider) Lookup(ctx context.Context, part PublicPart, market string) (SearchResult, error) {
	if !slices.Contains(ProviderMarkets(p.Provider), market) {
		return SearchResult{}, ErrMarket
	}
	ok, err := p.store.ReservePriceAttempt(ctx, p.limit)
	if err != nil {
		return SearchResult{}, errLedger
	}
	if !ok {
		if p.manual {
			return SearchResult{}, ErrQuota
		}
		return SearchResult{}, errBudget
	}
	return p.Provider.Lookup(ctx, part, market)
}

// Meter the leaves, so a cache hit costs nothing and a fallback can cost two.
func meter(p Provider, store ScheduleStore, limit int) Provider {
	switch f := p.(type) {
	case *Fallback:
		return meter(*f, store, limit)
	case Fallback:
		return Fallback{Primary: meter(f.Primary, store, limit), Secondary: meter(f.Secondary, store, limit)}
	default:
		return meteredProvider{Provider: p, store: store, limit: limit}
	}
}

type Schedule struct {
	catalogue   *Catalogue
	store       ScheduleStore
	provider    Provider
	market      string
	limit       int
	worker      sync.Mutex // Serializes ticks without blocking status reads.
	resumeAfter PublicPart
	mu          sync.Mutex
	lastRun     *time.Time
	reason      string
	running     bool
}

func NewSchedule(c *Catalogue, store ScheduleStore, market string, limit int) *Schedule {
	return &Schedule{catalogue: c, store: store, provider: meter(c.provider, store, limit), market: market, limit: limit}
}

func (s *Schedule) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Tick(ctx)
		}
	}
}

func (s *Schedule) Status(ctx context.Context) ScheduleStatus {
	if s == nil {
		return ScheduleStatus{State: "disabled"}
	}
	used, err := s.store.PriceAttempts(ctx)
	readiness, _ := s.catalogue.Readiness()
	s.mu.Lock()
	defer s.mu.Unlock()
	status := ScheduleStatus{Enabled: true, Market: s.market, DailyUsed: used, DailyBudget: s.limit, LastRunAt: s.lastRun, LastReason: s.reason, State: "idle"}
	switch {
	case err != nil:
		status.State = "unavailable"
	case s.running:
		status.State = "running"
	case readiness == ReadinessBadKey:
		status.State = "paused_bad_key"
	case s.reason == ReadinessQuota && s.lastRun.UTC().Format(time.DateOnly) == s.catalogue.now().UTC().Format(time.DateOnly):
		status.State = "paused_quota"
	case used >= s.limit:
		status.State = "budget_exhausted"
	}
	return status
}

func (s *Schedule) Tick(ctx context.Context) {
	if s == nil || ctx.Err() != nil || !s.worker.TryLock() {
		return
	}
	defer s.worker.Unlock()
	if s.Status(ctx).State != "idle" {
		return
	}
	now := s.catalogue.now().UTC()
	s.mu.Lock()
	s.lastRun = &now
	s.running = true
	s.mu.Unlock()
	reason := s.batch(ctx, now)
	s.mu.Lock()
	s.reason = reason
	s.running = false
	s.mu.Unlock()
}

func (s *Schedule) batch(ctx context.Context, now time.Time) string {
	parts, _, err := s.store.FleetParts(ctx, s.market)
	if err != nil {
		return ErrorUnavailable
	}
	// Resume after the failed part next hour, then wrap to the most common.
	start := 0
	for i, p := range parts {
		if p.PublicPart == s.resumeAfter {
			start = i + 1
			break
		}
	}
	s.resumeAfter = PublicPart{}
	checked := 0
	for i := range parts {
		p := parts[(start+i)%len(parts)]
		if !NeedsPrice(p, now) {
			continue
		}
		if ctx.Err() != nil {
			return ErrorUnavailable
		}
		_, err := s.catalogue.lookup(ctx, p.PublicPart, s.market, p.Result != nil, s.provider)
		if err != nil {
			s.resumeAfter = p.PublicPart
			switch {
			case errors.Is(err, errBudget):
				return "budget_exhausted"
			case errors.Is(err, errLedger):
				return ErrorUnavailable
			case errors.Is(err, ErrBusy):
				return ErrorBusy
			default:
				return ReadinessReason(err)
			}
		}
		checked++
		if checked == PriceBatch {
			break
		}
	}
	return ""
}

// FreeTier reserves before every uncached request, including failed attempts.
// Eight attempts per UTC day allow at most 248 in a 31-day calendar month.
func FreeTier(p Provider, store ScheduleStore) Provider {
	return meteredProvider{Provider: p, store: store, limit: 8, manual: true}
}
