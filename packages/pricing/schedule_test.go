package pricing

import (
	"context"
	"testing"
	"time"
)

type scheduleFixture struct {
	parts []FleetPart
	used  int
}

func (f *scheduleFixture) FleetParts(ctx context.Context, market string) ([]FleetPart, bool, error) {
	return f.parts, false, nil
}
func (f *scheduleFixture) PartsForDevice(ctx context.Context, market, device string) ([]FleetPart, bool, error) {
	panic("unexpected device lookup")
}
func (f *scheduleFixture) PriceAttempts(context.Context) (int, error) { return f.used, nil }
func (f *scheduleFixture) ReservePriceAttempt(_ context.Context, limit int) (bool, error) {
	if f.used >= limit {
		return false, nil
	}
	f.used++
	return true, nil
}

func TestScheduleBreakerAndSharedCache(t *testing.T) {
	ctx := context.Background()
	part := PublicPart{"Kingston", "KVR-123"}
	store := &scheduleFixture{parts: []FleetPart{{PublicPart: part}}}
	p := &stubProvider{err: ErrQuota}
	c := NewCatalogue(p, nil)
	now := time.Date(2026, 12, 1, 23, 59, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	s := NewSchedule(c, store, "US", 10)
	s.Tick(ctx)
	s.Tick(ctx)
	if got := s.Status(ctx); got.State != "paused_quota" || p.calls != 1 {
		t.Fatal(got)
	}
	now = now.Add(time.Minute)
	p.err = ErrKey
	s.Tick(ctx)
	if got := s.Status(ctx); got.State != "paused_bad_key" || p.calls != 2 {
		t.Fatal(got)
	}
	p.err = nil
	if _, err := c.Lookup(ctx, part, "US", true); err != nil {
		t.Fatal(err)
	}
	s.Tick(ctx)
	if got := s.Status(ctx); got.State != "idle" || p.calls != 3 || store.used != 2 {
		t.Fatalf("manual recovery or cache hit charged: %+v", got)
	}
	now = now.Add(EstimateAge)
	p.err = ErrShape
	s.Tick(ctx)
	if got := s.Status(ctx); got.LastReason != ReadinessResponseShape || store.used != 3 {
		t.Fatal(got)
	}
	if result, err := c.Lookup(ctx, part, "US", true); err != nil || !result.Stale {
		t.Fatal("lost stale result", err)
	}
}

func TestFreeTierCacheAndLimitAcrossRestart(t *testing.T) {
	ctx := context.Background()
	p, store := &stubProvider{}, &scheduleFixture{}
	c := NewCatalogue(FreeTier(p, store), nil)
	part := PublicPart{"Kingston", "KVR-123"}
	for i := 0; i < 8; i++ {
		if _, err := c.Lookup(ctx, part, "IN", true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Lookup(ctx, part, "IN", false); err != nil {
		t.Fatal(err)
	}
	c = NewCatalogue(FreeTier(p, store), nil)
	if _, err := c.Lookup(ctx, part, "IN", true); err != ErrQuota || p.calls != 8 {
		t.Fatal(err, p.calls)
	}
}
