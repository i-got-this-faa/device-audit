package auth

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

type testBudgetLifecycle struct{ webconsole.LifecycleConsole }

func (testBudgetLifecycle) ReplacementBudgetDevice(_ context.Context, id string) (webconsole.SavedLifecycleInputs, string, []string, error) {
	system, repair := 500.0, 80.0
	kind := "storage"
	saved := webconsole.SavedLifecycleInputs{PartCategory: &kind, Inputs: contracts.CostAgeInputsV2{Currency: "INR", ReplacementCostMajor: &system, RepairCostMajor: &repair}}
	if id == "endpoint:browser-a" {
		return saved, "repair", []string{"repair_economic", "elevated_failure_risk"}, nil
	}
	return saved, "replace", []string{"repair_uneconomic"}, nil
}

func TestReplacementBudgetAdminScenarios(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(&browserDevices{})
	s.UseLifecycle(testBudgetLifecycle{})
	server := newTestServer(t, s)
	viewer, _ := addSession(t, store, clock, "viewer:budget", RoleViewer)
	admin, _ := addSession(t, store, clock, "admin:budget", RoleAdmin)
	client := noRedirectClient()
	call := func(id, query string, want int) string {
		t.Helper()
		r := request(t, client, server.URL+"/console/api/replacement-budget?"+query, "GET", "", map[string]string{"Accept": "application/json"}, id)
		defer r.Body.Close()
		b := readBody(r)
		if r.StatusCode != want || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("got %d: %s want %d", r.StatusCode, b, want)
		}
		return b
	}
	call("", "currency=INR", 401)
	call(viewer, "currency=INR", 403)
	call(admin, "currency=INR&disposal_minor=500", 400)
	call(admin, "currency=INR&device=%ZZ", 400)
	call(admin, "currency=INR&device=endpoint:browser-a&device=%ZZ", 400)
	call(admin, "currency=INR&device=bad;selector", 400)
	call(admin, "currency=INR&device=endpoint:browser-fixture", 422)
	raw := call(admin, "currency=INR&system_cost_minor=45000&disposal_minor=500&resale_minor=1000", 200)
	if strings.Contains(raw, "endpoint:browser-fixture") {
		t.Fatal("fixture affected budget")
	}
	var answer struct {
		Plan           lifecycle.ReplacementBudget `json:"plan"`
		ReplaceAllNet  *lifecycle.BudgetRange      `json:"replace_all_net"`
		EvidenceLedNet *lifecycle.BudgetRange      `json:"evidence_led_net"`
		SystemOverride *lifecycle.BudgetRange      `json:"system_cost_override"`
		Disposal       int64                       `json:"disposal_minor_per_replaced_system"`
		Resale         int64                       `json:"resale_minor_per_replaced_system"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Plan.FleetSize != 2 || answer.Plan.Repair != 1 || answer.Plan.ReplacePercent == nil || *answer.Plan.ReplacePercent != 50 ||
		answer.Plan.CostAvoided == nil || answer.Plan.CostAvoided.Low != 37000 ||
		answer.ReplaceAllNet == nil || answer.ReplaceAllNet.Low != 89000 ||
		answer.EvidenceLedNet == nil || answer.EvidenceLedNet.Low != 52500 ||
		answer.SystemOverride == nil || answer.SystemOverride.Low != 45000 || answer.Disposal != 500 || answer.Resale != 1000 {
		t.Fatalf("unexpected report %s", raw)
	}
	if d := answer.Plan.Devices[0]; d.DeviceID != "endpoint:browser-a" || !slices.Equal(d.Reasons, []string{"elevated_failure_risk", "repair_economic"}) {
		t.Fatalf("drill-down lost the recommendation reasons: %+v", d)
	}

	for _, query := range []string{
		"system_cost_high_minor=50000", "system_cost_minor=45000&system_cost_high_minor=40000",
		"cycle_date=2026-10-20", "cycle_date=2029-10-22", "cycle_date=21-10-2026", "cycle_date=2026-10-21&cycle_date=2026-10-22",
	} {
		call(admin, "currency=INR&"+query, 400)
	}
	var ranged struct {
		CycleDate string                      `json:"cycle_date"`
		Plan      lifecycle.ReplacementBudget `json:"plan"`
	}
	if err := json.Unmarshal([]byte(call(admin, "currency=INR&system_cost_minor=45000&system_cost_high_minor=55000&cycle_date=2027-04-01", 200)), &ranged); err != nil {
		t.Fatal(err)
	}
	// The shared replacement quote cancels, so only the repair/replace difference remains a range.
	if ranged.CycleDate != "2027-04-01" || *ranged.Plan.ReplaceAll.Total != (lifecycle.BudgetRange{Low: 90000, High: 110000}) ||
		*ranged.Plan.EvidenceLed.Total != (lifecycle.BudgetRange{Low: 53000, High: 63000}) ||
		*ranged.Plan.CostAvoided != (lifecycle.BudgetRange{Low: 37000, High: 47000}) ||
		*ranged.Plan.RepairPercent != 50 || *ranged.Plan.UnknownPercent != 0 {
		t.Fatalf("unexpected estimate range: %+v", ranged)
	}
}

func TestReplacementBudgetReviewedQuotesAreScopedAndNeverDoubleCounted(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(&browserDevices{})
	s.UseLifecycle(testBudgetLifecycle{})
	server := newTestServer(t, s)
	admin, csrf := addSession(t, store, clock, "admin:budget-quotes", RoleAdmin)
	viewer, viewerCSRF := addSession(t, store, clock, "viewer:budget-quotes", RoleViewer)
	const origin = "https://console.example.test"
	amount := int64(3500)
	sample := budgetPartQuote{
		DeviceID: "endpoint:browser-a", ComponentID: "storage:disk-0", PartNumber: "ABC-123",
		SourceURL: "https://supplier.example/quote/1", Currency: "INR", QuotedOn: "2026-10-21", ValidThrough: "2026-10-22",
		InstalledMinor: &amount, Compatible: true,
	}
	call := func(session, token, origin, query string, want int, quotes ...budgetPartQuote) string {
		t.Helper()
		body, err := json.Marshal(map[string]any{"quotes": quotes})
		if err != nil {
			t.Fatal(err)
		}
		r := request(t, noRedirectClient(), server.URL+"/console/api/replacement-budget?currency=INR"+query, "POST", string(body),
			map[string]string{"Accept": "application/json", "Content-Type": "application/json", "Origin": origin, "X-CSRF-Token": token}, session)
		defer r.Body.Close()
		b := readBody(r)
		if r.StatusCode != want || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("status=%d body=%s want=%d", r.StatusCode, b, want)
		}
		return b
	}
	call("", "", origin, "", 401, sample)
	call(viewer, viewerCSRF, origin, "", 403, sample)
	call(admin, "", origin, "", 403, sample)
	call(admin, csrf, "https://other.example", "", 403, sample)
	call(admin, csrf, origin, "&device=endpoint:browser-b", 422, sample)
	call(admin, csrf, origin, "", 400, sample, sample)
	type reply struct {
		Plan     lifecycle.ReplacementBudget `json:"plan"`
		Reviewed []budgetPartQuote           `json:"reviewed_quotes"`
	}
	read := func(raw string) reply {
		t.Helper()
		var result reply
		if err := json.Unmarshal([]byte(raw), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	const device = "&device=endpoint:browser-a"
	partial := read(call(admin, csrf, origin, device, 200, sample))
	if partial.Plan.EvidenceLed.KnownSubtotal.Low != amount || partial.Plan.EvidenceLed.Total != nil ||
		len(partial.Plan.EvidenceLed.UnpricedDeviceIDs) != 1 || partial.Plan.CostAvoided != nil {
		t.Fatalf("partial quote became a complete budget: %+v", partial.Plan)
	}
	sample.CompletePlan = true
	full := read(call(admin, csrf, origin, device, 200, sample))
	if full.Plan.EvidenceLed.Total == nil || full.Plan.EvidenceLed.Total.Low != amount ||
		full.Plan.CostAvoided == nil || full.Plan.CostAvoided.Low != 50000-amount ||
		len(full.Reviewed) != 1 || full.Reviewed[0].SourceURL != sample.SourceURL {
		t.Fatalf("reviewed part was double counted or provenance missing: %+v", full)
	}
	type lapse struct {
		CycleDate string           `json:"cycle_date"`
		Lapsing   []budgetQuoteRef `json:"quotes_expiring_before_cycle"`
	}
	var today, later lapse
	_ = json.Unmarshal([]byte(call(admin, csrf, origin, device, 200, sample)), &today)
	_ = json.Unmarshal([]byte(call(admin, csrf, origin, device+"&cycle_date=2026-10-23", 200, sample)), &later)
	if today.CycleDate != "2026-10-21" || today.Lapsing == nil || len(today.Lapsing) != 0 ||
		later.CycleDate != "2026-10-23" || len(later.Lapsing) != 1 || later.Lapsing[0] != (budgetQuoteRef{sample.DeviceID, sample.ComponentID, "2026-10-22"}) {
		t.Fatalf("quotes lapsing before the cycle were not flagged: today=%+v later=%+v", today, later)
	}
	for _, edit := range []func(*budgetPartQuote){
		func(q *budgetPartQuote) { q.ValidThrough = "2026-10-20" },
		func(q *budgetPartQuote) { q.QuotedOn = "2026-09-20" },
		func(q *budgetPartQuote) { q.Compatible = false },
		func(q *budgetPartQuote) { q.Currency = "USD" },
		func(q *budgetPartQuote) { q.SourceURL = "http://supplier.example/" },
		func(q *budgetPartQuote) { q.InstalledMinor = nil },
	} {
		bad := sample
		edit(&bad)
		call(admin, csrf, origin, device, 400, bad)
	}
	sample.DeviceID = "endpoint:browser-b"
	call(admin, csrf, origin, "&device=endpoint:browser-b", 422, sample)
}

type budgetInventory struct {
	browserFleetParts
	parts []pricing.FleetPart
}

func (b *budgetInventory) PartsForDevice(context.Context, string, string) ([]pricing.FleetPart, bool, error) {
	return b.parts, false, nil
}

func TestBudgetStoredListings(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(&browserDevices{})
	s.UseLifecycle(testBudgetLifecycle{})
	inventory := &budgetInventory{}
	s.fleetParts = inventory
	s.pricing = pricing.NewCatalogue(browserPartPrices{}, nil)
	server := newTestServer(t, s)
	admin, _ := addSession(t, store, clock, "admin:budget", RoleAdmin)
	parts, _, _ := inventory.FleetParts(t.Context(), "IN")
	parts[0].Result.CheckedAt = clock.Now()
	other := *parts[0].Result
	other.Currency = "USD"
	stale := *parts[0].Result
	stale.CheckedAt = clock.Now().Add(-pricing.EstimateAge)
	for _, tc := range []struct {
		name    string
		parts   []pricing.FleetPart
		partial bool
		priced  bool
	}{
		{"complete", parts[:1], false, true},
		{"missing", nil, true, false},
		{"partial", parts, true, true},
		{"currency", []pricing.FleetPart{parts[0], {Result: &other}}, true, true},
		{"expired", []pricing.FleetPart{{Result: &stale}}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inventory.parts = tc.parts
			r := request(t, noRedirectClient(), server.URL+"/console/api/replacement-budget?currency=INR", "GET", "", map[string]string{"Accept": "application/json"}, admin)
			defer r.Body.Close()
			var reply struct {
				Parts *struct {
					Low, High *int64
					Partial   bool
					Currency  string
					Providers []string
				} `json:"parts_estimate"`
			}
			if err := json.NewDecoder(r.Body).Decode(&reply); err != nil {
				t.Fatal(err)
			}
			p := reply.Parts
			if p == nil || p.Currency != "INR" || p.Partial != tc.partial || (p.Low != nil) != tc.priced || (p.High != nil) != tc.priced || tc.priced && (*p.Low != 620000 || *p.High != 660000 || !slices.Equal(p.Providers, []string{"ebay"})) {
				t.Fatalf("unexpected fleet estimate %+v", p)
			}
		})
	}
}

func TestReplacementBudgetManualWithoutProvider(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.UseDevices(&browserDevices{})
	s.UseLifecycle(testBudgetLifecycle{})
	s.fleetParts = &budgetInventory{parts: []pricing.FleetPart{{Model: "disk", Manual: &pricing.ManualPrice{Market: "IN", AmountMinor: 1200, SetAt: clock.Now()}}}}
	server := newTestServer(t, s)
	admin, _ := addSession(t, store, clock, "admin:manual", RoleAdmin)
	for _, url := range []string{"/console/api/replacement-budget?currency=INR", "/console/api/part-prices/fleet?market=IN&device_id=endpoint:browser-a"} {
		r := request(t, noRedirectClient(), server.URL+url, "GET", "", map[string]string{"Accept": "application/json"}, admin)
		var reply struct {
			Parts pricing.PartsEstimate `json:"parts_estimate"`
		}
		err := json.NewDecoder(r.Body).Decode(&reply)
		r.Body.Close()
		p := reply.Parts
		if err != nil || p.Low == nil || *p.Low <= 0 || *p.Low != *p.High || !slices.Equal(p.Providers, []string{"manual"}) || len(p.ManualDates) != 1 {
			t.Fatalf("%s %+v %v", url, p, err)
		}
	}
}
