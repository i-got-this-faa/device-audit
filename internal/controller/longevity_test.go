package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

// LIF03 #122 at the controller boundary with real PostgreSQL: stored
// predictions from a promoted model, a real diagnostic result and a restart.
func TestLongevityEstimateReadsStoredTrendAndDiagnostics(t *testing.T) {
	const device, empty = "device:lg-a", "device:lg-empty"
	b := newForecastDiagnosticBed(t, device, empty)
	ctx := context.Background()
	request := func(id string, from, to time.Time) contracts.LongevityEstimateRequestV1 {
		return contracts.LongevityEstimateRequestV1{SchemaVersion: contracts.LongevityEstimateRequestV1Version,
			MethodologyVersion: contracts.LongevityMethodologyV1, DeviceID: id, WindowStart: from, WindowEnd: to}
	}
	estimate := func(repo *PostgresRepository, r contracts.LongevityEstimateRequestV1) contracts.LongevityEstimateV1 {
		t.Helper()
		out, err := repo.EstimateLongevity(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Three healthy assessments a day apart, then a degraded one. Telemetry
	// sequence s was collected on day s-2.
	healthy, degraded := map[uint64][3]int64{}, map[uint64][3]int64{}
	for seq := uint64(2); seq <= 29; seq++ {
		healthy[seq] = [3]int64{0, 10448 + 24*int64(seq), 0}
		degraded[seq] = healthy[seq]
	}
	degraded[27], degraded[28], degraded[29] = [3]int64{8, healthy[27][1], 0}, [3]int64{8, healthy[28][1], 0}, [3]int64{16, healthy[29][1], 0}
	day := func(n int) time.Time { return b.startDay.AddDate(0, 0, n).Add(20 * time.Minute) }
	for _, n := range []int{24, 25, 26} {
		b.assess(t, b.repo, device, day(n), healthy)
	}
	b.assess(t, b.repo, device, day(27), degraded)
	window := request(device, b.startDay, day(27).Add(time.Hour))

	if _, err := b.repo.EstimateLongevity(ctx, contracts.LongevityEstimateRequestV1{}); !errors.Is(err, contracts.LongevityRejectionInvalidRequest) {
		t.Fatalf("malformed request: %v", err)
	}
	if _, err := b.repo.EstimateLongevity(ctx, request("device:lg-missing", window.WindowStart, window.WindowEnd)); !errors.Is(err, ErrRepositoryNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
	if got := estimate(b.repo, request(empty, window.WindowStart, window.WindowEnd)); got.Status != contracts.LongevityStatusInsufficient ||
		!reflect.DeepEqual(got.Reasons, []string{contracts.LongevityReasonPointsInsufficient}) || got.Trend.RecordsRead != 0 {
		t.Fatalf("no history: %+v", got)
	}

	// Four stored points from one promoted model; the newest is degraded, so
	// no estimate is made until a bounded diagnostic has completed.
	first := estimate(b.repo, window)
	if first.Trend.RecordsRead != 4 || first.Trend.PointsUsed != 4 || first.Trend.Model == nil || first.Trend.Model.Version != b.manifest.ModelVersion ||
		*first.Trend.LatestStatus != "degraded" || first.Trend.SpanHours != 72 || first.Diagnostics != (contracts.LongevityDiagnosticsV1{}) {
		t.Fatalf("stored trend: %+v", first.Trend)
	}
	if first.Status != contracts.LongevityStatusInsufficient || !reflect.DeepEqual(first.Reasons, []string{contracts.LongevityReasonDiagnosticMissing}) {
		t.Fatalf("a degraded newest point without a diagnostic must not be estimated: %s %v", first.Status, first.Reasons)
	}

	// Run the bounded diagnostic the degraded forecast calls for.
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize))
	actor := workflows.Actor{Issuer: "https://id.example.test", Subject: "admin:lg"}
	launched, err := b.repo.TriggerForecastDiagnostics(ctx, device, diagKey, actor)
	if err != nil || len(launched.Decisions) != 1 {
		t.Fatalf("diagnostic setup: %+v err=%v", launched, err)
	}
	poll, err := b.repo.PollDiagnosticAssignments(ctx, device, time.Minute)
	if err != nil || len(poll.Assignments) != 1 {
		t.Fatalf("poll: %+v err=%v", poll, err)
	}
	runner := workflows.NewProbeRunner(func(context.Context, workflows.Request) ([]byte, error) {
		return []byte(`{"schema_version":"device-audit.probe-evidence.v1","health":"ok"}`), nil
	})
	result, err := workflows.ExecuteAssignedToResult(ctx, runner, poll.Assignments[0], diagKey.Public().(ed25519.PublicKey), b.devices[device].signing,
		b.repo.deploymentID, device, "boot:lg:1", "ref:lg:1", 30, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	window.WindowEnd = b.clock.Now().Add(time.Hour)
	withDiagnostic := estimate(b.repo, window)
	if withDiagnostic.Diagnostics.Succeeded != 1 || withDiagnostic.Diagnostics.Other != 0 {
		t.Fatalf("diagnostic count: %+v", withDiagnostic.Diagnostics)
	}
	// The model's real probabilities put the 90% quantile past span + horizon,
	// so only a lower bound within the supported horizon is reported.
	if withDiagnostic.Status != contracts.LongevityStatusHorizonLimited || withDiagnostic.RemainingLifeHours.Point != nil ||
		withDiagnostic.RemainingLifeHours.Low > *withDiagnostic.SupportedHorizonHours || *withDiagnostic.SupportedHorizonHours != 72+168 {
		t.Fatalf("estimate with diagnostic: %s %v %+v", withDiagnostic.Status, withDiagnostic.Reasons, withDiagnostic.RemainingLifeHours)
	}
	// A window that excludes the diagnostic does not count it.
	if got := estimate(b.repo, request(device, b.startDay, day(27))); got.Diagnostics.Succeeded != 0 {
		t.Fatalf("diagnostic outside window counted: %+v", got.Diagnostics)
	}

	// Restart: a new repository on the same database gives the same answer.
	restarted, err := NewPostgresRepository(ctx, b.db, RepositoryConfig{DeploymentID: b.repo.deploymentID, Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	if again := estimate(restarted, window); !reflect.DeepEqual(again, withDiagnostic) {
		t.Fatalf("estimate changed across restart:\n%+v\n%+v", again, withDiagnostic)
	}

	// Once the newest prediction expires, nothing is extrapolated from it.
	b.clock.Advance(8 * 24 * time.Hour)
	stale := estimate(b.repo, window)
	if stale.Status != contracts.LongevityStatusInsufficient || stale.RemainingLifeHours != nil {
		t.Fatalf("expired newest prediction: %+v", stale)
	}
	found := false
	for _, r := range stale.Reasons {
		found = found || r == contracts.LongevityReasonLatestNotCurrent
	}
	if !found {
		t.Fatalf("expired newest prediction reasons: %v", stale.Reasons)
	}

	// The route.
	service, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, DeviceState: service}).Handler()
	admin, csrf := b.addSession(t, "admin:lg-route", auth.RoleAdmin, 0)
	viewer, viewerCSRF := b.addSession(t, "viewer:lg-route", auth.RoleViewer, 0)
	call := func(path string, body any, cookie, token string, want int) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if token != "" {
			req.Header.Set("Origin", "https://console.example.test")
			req.Header.Set("X-CSRF-Token", token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("POST %s: %d want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	path := "/console/api/devices/" + device + "/longevity-estimates"
	call(path, window, "", "", http.StatusUnauthorized)
	call(path, window, viewer, viewerCSRF, http.StatusForbidden)
	call("/console/api/devices/"+empty+"/longevity-estimates", window, admin, csrf, http.StatusBadRequest)
	call(path+"?x=1", window, admin, csrf, http.StatusBadRequest)
	call(path, map[string]any{"schema_version": contracts.LongevityEstimateRequestV1Version}, admin, csrf, http.StatusBadRequest)
	tooLong := window
	tooLong.WindowStart = tooLong.WindowEnd.Add(-181 * 24 * time.Hour)
	call(path, tooLong, admin, csrf, http.StatusBadRequest)
	missing := request("device:lg-missing", window.WindowStart, window.WindowEnd)
	call("/console/api/devices/device:lg-missing/longevity-estimates", missing, admin, csrf, http.StatusNotFound)
	var served contracts.LongevityEstimateV1
	if raw := call(path, window, admin, csrf, http.StatusOK); json.Unmarshal(raw, &served) != nil || served.Validate() != nil ||
		!reflect.DeepEqual(served.Reasons, stale.Reasons) {
		t.Fatalf("served estimate: %s", raw)
	}
}
