package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

type stubPartPricing struct {
	reason  string
	last    time.Time
	markets []string
	result  pricing.SearchResult
	err     error
	lookups []pricing.PublicPart
}

func (p *stubPartPricing) Readiness() (string, time.Time) { return p.reason, p.last }

func (p *stubPartPricing) SupportedMarkets() []string { return append([]string(nil), p.markets...) }

func (p *stubPartPricing) Lookup(_ context.Context, part pricing.PublicPart, _ string, _ bool) (pricing.SearchResult, error) {
	p.lookups = append(p.lookups, part)
	if p.err != nil {
		return pricing.SearchResult{}, p.err
	}
	return p.result, nil
}

type scopedFleetParts struct {
	byDevice map[string][]pricing.FleetPart
	err      error
	gotDev   string
}

func (f *scopedFleetParts) PartsForDevice(_ context.Context, _ string, device string) ([]pricing.FleetPart, bool, error) {
	f.gotDev = device
	if f.err != nil {
		return nil, false, f.err
	}
	return f.byDevice[device], false, nil
}

func (f *scopedFleetParts) FleetParts(ctx context.Context, market string) ([]pricing.FleetPart, bool, error) {
	return f.PartsForDevice(ctx, market, "")
}

func decodePartPriceError(t *testing.T, r *http.Response) (partPriceError, string) {
	t.Helper()
	body := readBody(r)
	r.Body.Close()
	var errResp partPriceError
	if err := json.Unmarshal([]byte(body), &errResp); err != nil {
		t.Fatalf("expected JSON error body, got %q (%v)", body, err)
	}
	return errResp, body
}

func TestPartPricesStatusExposesSupportedMarketsAndAdminOnlyReadiness(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	s.pricing = &stubPartPricing{reason: pricing.ReadinessBadKey, markets: []string{"US", "GB", "DE"}}
	server := newTestServer(t, s)
	viewer, _ := addSession(t, store, clock, "viewer:pricing", RoleViewer)
	admin, _ := addSession(t, store, clock, "admin:pricing", RoleAdmin)

	for _, tc := range []struct {
		name       string
		cookie     string
		wantReason string
	}{
		{"viewer", viewer, ""},
		{"admin", admin, pricing.ReadinessBadKey},
	} {
		r := request(t, noRedirectClient(), server.URL+"/console/api/part-prices", "GET", "", map[string]string{"Accept": "application/json"}, tc.cookie)
		body := readBody(r)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d: %s", tc.name, r.StatusCode, body)
		}
		var got struct {
			Enabled          bool            `json:"enabled"`
			SupportedMarkets []string        `json:"supported_markets"`
			Reason           string          `json:"reason"`
			Schedule         json.RawMessage `json:"schedule"`
		}
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		if (got.Schedule != nil) != (tc.name == "admin") {
			t.Fatalf("%s schedule: %s", tc.name, body)
		}
		if !got.Enabled || !slices.Equal(got.SupportedMarkets, []string{"US", "GB", "DE"}) || got.Reason != tc.wantReason {
			t.Fatalf("%s got = %+v", tc.name, got)
		}
	}
}

func TestPartPricesClosedErrorReasonsAndRoleIsolation(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	server := newTestServer(t, s)
	viewer, viewerCSRF := addSession(t, store, clock, "viewer:pricing", RoleViewer)
	admin, adminCSRF := addSession(t, store, clock, "admin:pricing", RoleAdmin)

	const origin = "https://console.example.test"
	post := func(cookie, csrf, payload string) *http.Response {
		return request(t, noRedirectClient(), server.URL+"/console/api/part-prices", "POST", payload, map[string]string{
			"Content-Type": "application/json",
			"Origin":       origin,
			"X-CSRF-Token": csrf,
		}, cookie)
	}

	// Disabled returns 503 disabled.
	r := post(admin, adminCSRF, `{"manufacturer":"Dell","part_number":"ABC-123","market":"US","public_part_confirmed":true}`)
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("disabled status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorDisabled {
		t.Fatalf("disabled reason = %+v", errResp)
	}

	// eBay-only catalogue rejects IN with unsupported_market and supported_markets.
	s.pricing = pricing.NewCatalogue(pricing.NewEBay("id:secret"), nil)
	r = post(viewer, viewerCSRF, `{"manufacturer":"Dell","part_number":"ABC-123","market":"IN","public_part_confirmed":true}`)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsupported market status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorUnsupportedMarket || !slices.Equal(errResp.SupportedMarkets, []string{"US", "GB", "DE"}) {
		t.Fatalf("unsupported market resp = %+v", errResp)
	}

	// Unconfirmed / invalid part returns 400 invalid_part.
	r = post(viewer, viewerCSRF, `{"manufacturer":"Dell","part_number":"X","market":"US","public_part_confirmed":true}`)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid part status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorInvalidPart {
		t.Fatalf("invalid part resp = %+v", errResp)
	}

	// Busy returns 429 busy.
	s.pricing = &stubPartPricing{markets: []string{"IN", "US", "GB", "DE"}, err: pricing.ErrBusy}
	r = post(viewer, viewerCSRF, `{"manufacturer":"Dell","part_number":"ABC-123","market":"US","public_part_confirmed":true}`)
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("busy status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorBusy {
		t.Fatalf("busy resp = %+v", errResp)
	}

	// Provider failures expose readiness codes only to admins, never viewers, and never raw upstream text.
	for _, tc := range []struct {
		name      string
		err       error
		wantAdmin string
	}{
		{"bad_key", fmt.Errorf("RAW_UPSTREAM_KEY: %w", pricing.ErrKey), pricing.ReadinessBadKey},
		{"quota", fmt.Errorf("RAW_UPSTREAM_QUOTA: %w", pricing.ErrQuota), pricing.ReadinessQuota},
		{"network", fmt.Errorf("RAW_UPSTREAM_NET: %w", pricing.ErrUnavailable), pricing.ReadinessNetwork},
		{"response_shape", fmt.Errorf("RAW_UPSTREAM_SHAPE: %w", pricing.ErrShape), pricing.ReadinessResponseShape},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.pricing = &stubPartPricing{markets: []string{"US", "GB", "DE"}, err: tc.err}

			rAdmin := post(admin, adminCSRF, `{"manufacturer":"Dell","part_number":"ABC-123","market":"US","public_part_confirmed":true}`)
			if rAdmin.StatusCode != http.StatusBadGateway {
				t.Fatalf("admin status = %d", rAdmin.StatusCode)
			}
			gotAdmin, rawAdmin := decodePartPriceError(t, rAdmin)
			if gotAdmin.Reason != tc.wantAdmin || strings.Contains(rawAdmin, "RAW_UPSTREAM") {
				t.Fatalf("admin resp = %+v raw=%q want %q", gotAdmin, rawAdmin, tc.wantAdmin)
			}

			rViewer := post(viewer, viewerCSRF, `{"manufacturer":"Dell","part_number":"ABC-123","market":"US","public_part_confirmed":true}`)
			if rViewer.StatusCode != http.StatusBadGateway {
				t.Fatalf("viewer status = %d", rViewer.StatusCode)
			}
			gotViewer, rawViewer := decodePartPriceError(t, rViewer)
			if gotViewer.Reason != pricing.ErrorUnavailable || strings.Contains(rawViewer, "RAW_UPSTREAM") || slices.Contains(pricing.ReadinessReasons, gotViewer.Reason) {
				t.Fatalf("viewer resp = %+v raw=%q", gotViewer, rawViewer)
			}
		})
	}
}

func TestFleetPartPricesErrorsAndPerDeviceBatchPricing(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	server := newTestServer(t, s)
	viewer, viewerCSRF := addSession(t, store, clock, "viewer:fleet-price", RoleViewer)
	admin, adminCSRF := addSession(t, store, clock, "admin:fleet-price", RoleAdmin)

	const origin = "https://console.example.test"
	postFleet := func(cookie, csrf, payload string) *http.Response {
		return request(t, noRedirectClient(), server.URL+"/console/api/part-prices/fleet", "POST", payload, map[string]string{
			"Content-Type": "application/json",
			"Origin":       origin,
			"X-CSRF-Token": csrf,
		}, cookie)
	}

	// Viewer cannot trigger fleet or device pricing.
	r := postFleet(viewer, viewerCSRF, `{"market":"US","public_parts_confirmed":true}`)
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer POST fleet status = %d", r.StatusCode)
	}

	// Disabled returns 503 disabled on GET and POST.
	r = request(t, noRedirectClient(), server.URL+"/console/api/part-prices/fleet?market=US", "GET", "", nil, viewer)
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET disabled status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorDisabled {
		t.Fatalf("GET disabled resp = %+v", errResp)
	}
	r = postFleet(admin, adminCSRF, `{"market":"US","public_parts_confirmed":true}`)
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST disabled status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorDisabled {
		t.Fatalf("POST disabled resp = %+v", errResp)
	}

	pricedResult := pricing.SearchResult{
		Provider: "ebay", Market: "US", Currency: "USD", CheckedAt: clock.Now(),
		Leads: []pricing.Lead{
			{Title: "Dell ABC-123", Seller: "s1", URL: "https://example.com/1", Currency: "USD", PriceMinor: 4000, Condition: "new"},
			{Title: "Dell ABC-123", Seller: "s2", URL: "https://example.com/2", Currency: "USD", PriceMinor: 4200, Condition: "new"},
			{Title: "Dell ABC-123", Seller: "s3", URL: "https://example.com/3", Currency: "USD", PriceMinor: 4400, Condition: "new"},
		},
	}
	stub := &stubPartPricing{markets: []string{"US", "GB", "DE"}, result: pricedResult}
	fleet := &scopedFleetParts{
		byDevice: map[string][]pricing.FleetPart{
			"": {
				{PublicPart: pricing.PublicPart{Manufacturer: "Dell", PartNumber: "ABC-123"}, Type: "storage", Devices: 1},
				{PublicPart: pricing.PublicPart{Manufacturer: "Kingston", PartNumber: "KVR32S22S8/16"}, Type: "memory", Devices: 2},
			},
			"device:one": {
				{PublicPart: pricing.PublicPart{Manufacturer: "Dell", PartNumber: "ABC-123"}, Type: "storage", Devices: 1},
			},
		},
	}
	s.pricing = stub
	s.fleetParts = fleet

	// GET exposes supported_markets.
	r = request(t, noRedirectClient(), server.URL+"/console/api/part-prices/fleet?market=US&device_id=device:one", "GET", "", nil, viewer)
	body := readBody(r)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET fleet status = %d: %s", r.StatusCode, body)
	}
	var getResp struct {
		SupportedMarkets []string `json:"supported_markets"`
		Unpriced         int      `json:"unpriced"`
	}
	if err := json.Unmarshal([]byte(body), &getResp); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(getResp.SupportedMarkets, []string{"US", "GB", "DE"}) || getResp.Unpriced != 1 {
		t.Fatalf("GET fleet resp = %+v", getResp)
	}

	// Invalid device_id returns 400 invalid_part.
	r = postFleet(admin, adminCSRF, `{"market":"US","device_id":"bad id","public_parts_confirmed":true}`)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad device_id status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorInvalidPart {
		t.Fatalf("bad device_id resp = %+v", errResp)
	}

	// Unsupported market returns 400 unsupported_market with supported_markets.
	r = postFleet(admin, adminCSRF, `{"market":"IN","device_id":"device:one","public_parts_confirmed":true}`)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsupported market status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorUnsupportedMarket || !slices.Equal(errResp.SupportedMarkets, []string{"US", "GB", "DE"}) {
		t.Fatalf("unsupported market resp = %+v", errResp)
	}

	// Scoped POST with device_id prices only that device's parts.
	r = postFleet(admin, adminCSRF, `{"market":"US","device_id":"device:one","public_parts_confirmed":true}`)
	body = readBody(r)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("scoped POST status = %d: %s", r.StatusCode, body)
	}
	if fleet.gotDev != "device:one" || len(stub.lookups) != 1 || stub.lookups[0].PartNumber != "ABC-123" {
		t.Fatalf("scoped lookup gotDev=%q lookups=%+v", fleet.gotDev, stub.lookups)
	}
	var batchResp struct {
		Priced    int `json:"priced"`
		Remaining int `json:"remaining"`
	}
	if err := json.Unmarshal([]byte(body), &batchResp); err != nil {
		t.Fatal(err)
	}
	if batchResp.Priced != 1 || batchResp.Remaining != 0 {
		t.Fatalf("batchResp = %+v", batchResp)
	}

	// Busy returns 429 busy.
	stub.err = pricing.ErrBusy
	r = postFleet(admin, adminCSRF, `{"market":"US","device_id":"device:one","public_parts_confirmed":true}`)
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("busy status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorBusy {
		t.Fatalf("busy resp = %+v", errResp)
	}

	// Provider failures return 502 with exact readiness codes.
	for _, tc := range []struct {
		err  error
		want string
	}{
		{pricing.ErrKey, pricing.ReadinessBadKey},
		{pricing.ErrQuota, pricing.ReadinessQuota},
		{pricing.ErrUnavailable, pricing.ReadinessNetwork},
		{pricing.ErrShape, pricing.ReadinessResponseShape},
	} {
		stub.err = tc.err
		r = postFleet(admin, adminCSRF, `{"market":"US","device_id":"device:one","public_parts_confirmed":true}`)
		if r.StatusCode != http.StatusBadGateway {
			t.Fatalf("%s status = %d", tc.want, r.StatusCode)
		}
		if errResp, _ := decodePartPriceError(t, r); errResp.Reason != tc.want {
			t.Fatalf("%s resp = %+v", tc.want, errResp)
		}
	}

	// FleetParts storage error returns 503 unavailable.
	fleet.err = errors.New("db down")
	r = postFleet(admin, adminCSRF, `{"market":"US","public_parts_confirmed":true}`)
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("db down status = %d", r.StatusCode)
	}
	if errResp, _ := decodePartPriceError(t, r); errResp.Reason != pricing.ErrorUnavailable {
		t.Fatalf("db down resp = %+v", errResp)
	}
}
