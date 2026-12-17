package controller

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

// Keep the real Shopping request builder and error classification, routing
// every request in this non-parallel test exclusively to the recorder.
type shoppingRecorder struct{ server *httptest.Server }

func (r shoppingRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	local := req.Clone(req.Context())
	local.URL.Host = r.server.Listener.Addr().String()
	return r.server.Client().Transport.RoundTrip(local)
}

func TestPriceSchedule(t *testing.T) {
	db, _ := openRepositoryTestDB(t)
	repo := fixtureRepository(t, db)
	enrolled := enrollRepositoryFixture(t, repo)
	ctx := context.Background()
	if _, err := repo.UpdateInventory(ctx, inventoryUpdate(enrolled.DeviceID, repo.now()), "https://id.example.test", "admin:one"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE inventory_revisions SET inventory=jsonb_set(inventory,'{components}',
 (SELECT jsonb_agg(jsonb_build_object('type','memory','manufacturer','KINGSTON','part_number','KVR-'||i)) FROM generate_series(100,130) i))
 WHERE device_id=$1`, enrolled.DeviceID); err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 12, 1, 23, 59, 59, 0, time.UTC)
	repo.now = func() time.Time { return day }
	var calls, code atomic.Int32
	var searches sync.Map
	code.Store(200)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		searches.Store(calls.Add(1), r.URL.Query().Get("q"))
		raw, err := httputil.DumpRequest(r, true)
		q := r.URL.Query()
		if err != nil || strings.Contains(string(raw), enrolled.DeviceID) || !strings.HasPrefix(q.Get("q"), "KINGSTON KVR-") || q.Get("gl") != "us" || len(q) != 5 {
			t.Errorf("unexpected search %s", raw)
		}
		w.WriteHeader(int(code.Load()))
		fmt.Fprint(w, `{"shopping_results":[]}`)
	}))
	defer server.Close()
	original := http.DefaultTransport
	http.DefaultTransport = shoppingRecorder{server}
	defer func() { http.DefaultTransport = original }()
	p := pricing.NewShopping("fixture")
	worker := func(provider pricing.Provider, limit int) *pricing.Schedule {
		return pricing.NewSchedule(pricing.NewCatalogue(provider, repo.PartPriceStore()), repo, "US", limit)
	}
	var disabled *pricing.Schedule
	disabled.Tick(ctx)
	if disabled.Status(ctx).Enabled || calls.Load() != 0 {
		t.Fatal("lookup before opt-in")
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { worker(p, 3).Tick(ctx) })
	}
	wg.Wait()
	restarted := worker(p, 3)
	restarted.Tick(ctx)
	if got := restarted.Status(ctx); calls.Load() != 3 || got.DailyUsed != 3 || got.State != "budget_exhausted" {
		t.Fatalf("replicas and restart: %d calls %+v", calls.Load(), got)
	}
	parts, _, err := repo.FleetParts(ctx, "US")
	if err != nil || len(parts) == 0 || parts[0].Result == nil || parts[0].Result.Estimate.Status != pricing.EstimateNoOffers || pricing.NeedsPrice(parts[0], time.Now()) {
		t.Fatalf("empty result not persisted: %v", err)
	}
	day = day.Add(time.Second)
	fallback := worker(pricing.Fallback{Primary: p, Secondary: p}, 2)
	fallback.Tick(ctx)
	if got := fallback.Status(ctx); calls.Load() != 5 || got.DailyUsed != 2 {
		t.Fatalf("fallback after rollover: %d calls %+v", calls.Load(), got)
	}
	day = day.Add(24 * time.Hour)
	code.Store(401)
	bad := worker(p, 3)
	bad.Tick(ctx)
	bad.Tick(ctx)
	if got := bad.Status(ctx); calls.Load() != 6 || got.DailyUsed != 1 || got.State != "paused_bad_key" || got.LastReason != "bad_key" {
		t.Fatalf("401: %d calls %+v", calls.Load(), got)
	}
	query := func(i int32) string { q, _ := searches.Load(i); return q.(string) }
	if query(4) != query(5) || query(4) == query(1) {
		t.Fatal("fallback must search the same new part twice")
	}
	day = day.Add(24 * time.Hour)
	code.Store(500)
	retry := worker(p, 20)
	retry.Tick(ctx)
	if got := retry.Status(ctx); got.LastReason != "network" || got.DailyUsed != 1 {
		t.Fatal(got)
	}
	code.Store(200)
	retry.Tick(ctx)
	if got := retry.Status(ctx); got.DailyUsed != 1+pricing.PriceBatch || query(7) == query(8) {
		t.Fatalf("failure starved subsequent parts: %+v", got)
	}
}
