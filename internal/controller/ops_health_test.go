package controller

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/contracts/policy"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/audit"
	"github.com/i-got-this-faa/device-audit/packages/federated"
)

const opsTestToken = "ops-test-metrics-token-0123456789"

// toggle is a dependency that can be failed and recovered.
type toggle struct{ down atomic.Bool }

func (t *toggle) probe(context.Context) error {
	if t.down.Load() {
		return errors.New("injected failure")
	}
	return nil
}

func firing(snap OpsSnapshot) map[string]bool {
	out := map[string]bool{}
	for _, a := range snap.Alerts {
		if a.Firing {
			out[a.ID] = true
		}
	}
	return out
}

func scrape(t *testing.T, handler http.Handler, path, token string, want int) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("GET %s: %d want %d: %s", path, w.Code, want, w.Body.String())
	}
	return w.Body.String()
}

func TestOpsHealthDependencyFailuresNeverReportReadyAndRecover(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:ops-a"
	keys := enrollTestDevice(t, b, device)
	acceptTelemetrySample(t, b, device, keys, 2, b.clock.Now().Add(time.Minute), nil)

	ops, err := NewOpsHealthService(b.repo, b.admin, opsTestToken, OpsThresholds{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewOpsHealthService(b.repo, b.admin, "short", OpsThresholds{}); err == nil {
		t.Fatal("a short metrics token was accepted")
	}
	if err := ops.AddProbe("anything-else", func(context.Context) error { return nil }); err == nil {
		t.Fatal("an unbounded dependency name was accepted")
	}
	relay, chain, database, relayAdmission := &toggle{}, &toggle{}, &toggle{}, &toggle{}
	realPing := ops.probes[OpsDependencyDatabase]
	if err := ops.AddProbe(OpsDependencyDatabase, func(ctx context.Context) error {
		if err := database.probe(ctx); err != nil {
			return err
		}
		return realPing(ctx)
	}); err != nil {
		t.Fatal(err)
	}
	for name, probe := range map[string]OpsProbe{OpsDependencyRelay: relay.probe, OpsDependencyChain: chain.probe, OpsDependencyRelayAdmission: relayAdmission.probe} {
		if err := ops.AddProbe(name, probe); err != nil {
			t.Fatal(err)
		}
	}
	api := NewAPI(Config{MaxDevices: 1, Auth: b.admin, DatabaseStatus: "connected", SchemaVersion: 21, Ops: ops})
	handler := api.Handler()
	step := func() { b.clock.Advance(10 * time.Second) } // past the five-second result cache

	// Healthy: ready everywhere, nothing firing, real database state reported.
	if snap := ops.Evaluate(ctx); !snap.Ready || len(firing(snap)) != 0 || snap.Dependencies[OpsDependencyDatabase] != "ok" {
		t.Fatalf("healthy: %+v", snap)
	}
	scrape(t, handler, "/readyz", "", http.StatusOK)
	if body := scrape(t, handler, "/healthz", "", http.StatusOK); !strings.Contains(body, `"status":"ok"`) || !strings.Contains(body, `"database":"connected"`) {
		t.Fatalf("healthy healthz: %s", body)
	}

	// Each injected failure fires its alert, turns readiness and healthz red, and
	// clears again when the dependency returns.
	for _, c := range []struct {
		name  string
		fail  *toggle
		alert string
	}{{"database", database, AlertDatabaseUnavailable}, {"relay", relay, AlertRelayUnavailable}, {"chain", chain, AlertChainUnavailable}, {"relay_admission", relayAdmission, AlertRelayAdmissionStale}} {
		step()
		c.fail.down.Store(true)
		snap := ops.Evaluate(ctx)
		if snap.Ready || !firing(snap)[c.alert] || snap.Dependencies[c.name] != "failing" {
			t.Fatalf("%s down: %+v", c.name, snap)
		}
		body := scrape(t, handler, "/readyz", "", http.StatusServiceUnavailable)
		if !strings.Contains(body, `"status":"not_ready"`) || !strings.Contains(body, `"`+c.name+`":"failing"`) {
			t.Fatalf("%s down readyz: %s", c.name, body)
		}
		health := scrape(t, handler, "/healthz", "", http.StatusServiceUnavailable)
		if !strings.Contains(health, `"status":"degraded"`) {
			t.Fatalf("%s down healthz: %s", c.name, health)
		}
		if c.name == "database" {
			if !strings.Contains(health, `"database":"unavailable"`) {
				t.Fatalf("healthz kept the startup database value: %s", health)
			}
			// Measurements that need the database are absent, not zero.
			if snap.NewestSampleAgeSeconds != nil || snap.AggregationFailures != nil {
				t.Fatalf("database outage reported measurements: %+v", snap)
			}
			if m := scrape(t, handler, "/metrics", opsTestToken, http.StatusOK); strings.Contains(m, "newest_sample_age") || strings.Contains(m, "device_audit_anchor_transactions") {
				t.Fatalf("database outage still exports database-derived series:\n%s", m)
			}
		}
		step()
		c.fail.down.Store(false)
		if snap := ops.Evaluate(ctx); !snap.Ready || firing(snap)[c.alert] {
			t.Fatalf("%s recovery: %+v", c.name, snap)
		}
		scrape(t, handler, "/readyz", "", http.StatusOK)
	}

	// Unconfigured dependencies are reported as such and never block readiness.
	bare, err := NewOpsHealthService(b.repo, nil, "", OpsThresholds{})
	if err != nil {
		t.Fatal(err)
	}
	if snap := bare.Evaluate(ctx); !snap.Ready || snap.Dependencies[OpsDependencyRelay] != "not_configured" || snap.Dependencies[OpsDependencyChain] != "not_configured" {
		t.Fatalf("bare: %+v", snap)
	}

	// Storage errors: real failed repository calls fire the alert and it clears
	// after a quiet window.
	step()
	expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	for i := 0; i < 5; i++ {
		if _, err := b.repo.PurgeExpiredAuditEvidence(expired, 1); !errors.Is(err, ErrRepositoryUnavailable) {
			t.Fatalf("injected storage failure %d: %v", i, err)
		}
	}
	snap := ops.Evaluate(ctx)
	if snap.StorageErrorsInWindow < 5 || !firing(snap)[AlertStorageErrors] {
		t.Fatalf("storage errors: %+v", snap)
	}
	if m := scrape(t, handler, "/metrics", opsTestToken, http.StatusOK); !strings.Contains(m, `device_audit_alert_firing{alert="storage_errors",severity="warning"} 1`) {
		t.Fatalf("metrics lack the firing storage alert:\n%s", m)
	}
	b.clock.Advance(4 * time.Minute)
	if !firing(ops.Evaluate(ctx))[AlertStorageErrors] {
		t.Fatal("storage alert cleared before the window passed")
	}
	b.clock.Advance(2 * time.Minute)
	if snap := ops.Evaluate(ctx); firing(snap)[AlertStorageErrors] || snap.StorageErrorsInWindow != 0 {
		t.Fatalf("storage alert did not recover: %+v", snap)
	}
	// A caller that goes away is not a storage fault.
	before := storageErrors.Load()
	gone, stop := context.WithCancel(ctx)
	stop()
	_, _ = b.repo.PurgeExpiredAuditEvidence(gone, 1)
	if storageErrors.Load() != before {
		t.Fatal("a cancelled request was counted as a storage error")
	}

	// Ingestion lag: the newest accepted sample ages past the threshold, then a
	// new sample clears it.
	step()
	if snap := ops.Evaluate(ctx); snap.NewestSampleAgeSeconds == nil || firing(snap)[AlertIngestionLag] {
		t.Fatalf("fresh sample: %+v", snap)
	}
	b.clock.Advance(20 * time.Minute)
	if snap := ops.Evaluate(ctx); !firing(snap)[AlertIngestionLag] || !snap.Ready {
		t.Fatalf("lagging ingestion: %+v", snap)
	}
	acceptTelemetrySample(t, b, device, keys, 3, b.clock.Now().Add(time.Second), nil)
	step()
	if snap := ops.Evaluate(ctx); firing(snap)[AlertIngestionLag] {
		t.Fatalf("ingestion lag did not recover: %+v", snap)
	}

	// Public telemetry is bounded and identifier-free.
	if scrape(t, handler, "/metrics", "", http.StatusUnauthorized) == "" || scrape(t, handler, "/metrics", "wrong-token", http.StatusUnauthorized) == "" {
		t.Fatal("metrics served without the token")
	}
	metrics := scrape(t, handler, "/metrics", opsTestToken, http.StatusOK)
	for _, forbidden := range []string{device, "device:", "manifest", "evm-tx", "round:"} {
		if strings.Contains(metrics, forbidden) {
			t.Fatalf("metrics leak %q:\n%s", forbidden, metrics)
		}
	}
	labels := map[string]bool{}
	for _, line := range strings.Split(metrics, "\n") {
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if i := strings.Index(line, "{"); i >= 0 {
			labels[line[:strings.Index(line, "}")+1]] = true
		}
	}
	if len(labels) > 4+4+len(ops.alerts(OpsSnapshot{})) {
		t.Fatalf("label sets are not bounded: %d\n%s", len(labels), metrics)
	}
	if without, err := NewOpsHealthService(b.repo, b.admin, "", OpsThresholds{}); err != nil {
		t.Fatal(err)
	} else {
		mux := http.NewServeMux()
		without.Register(mux)
		scrape(t, mux, "/metrics", opsTestToken, http.StatusNotFound)
	}
	// The administrator view needs an administrator session.
	scrape(t, handler, "/console/api/ops/health", "", http.StatusUnauthorized)
	viewer, _ := b.addSession(t, "viewer:ops", auth.RoleViewer, 0)
	admin, _ := b.addSession(t, "admin:ops", auth.RoleAdmin, 0)
	get := func(cookie string, want int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/console/api/ops/health", nil)
		r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("ops health: %d want %d: %s", w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	get(viewer, http.StatusForbidden)
	if body := get(admin, http.StatusOK); !strings.Contains(body, `"alerts"`) || strings.Contains(body, device) {
		t.Fatalf("admin view: %s", body)
	}
}

func TestOpsHealthReportsAnchorStatesAndAlertsThenRecovers(t *testing.T) {
	b := newAnchorTestBed(t)
	ctx := context.Background()
	a, store := b.anchorer(t)
	first, err := a.Submit(ctx, b.first.Commitment, anchorActor)
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.Submit(ctx, b.second.Commitment, anchorActor)
	if err != nil {
		t.Fatal(err)
	}
	trusted, independent := newReceiptTestNode(), newReceiptTestNode()
	tracker, err := audit.NewReceiptTracker(anchorTestDeployment(), store, trusted, independent, b.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	reconcile := func() {
		t.Helper()
		b.clock.Advance(time.Minute)
		if err := tracker.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ops, err := NewOpsHealthService(b.repo, nil, "", OpsThresholds{})
	if err != nil {
		t.Fatal(err)
	}
	reconcile()
	snap := ops.Evaluate(ctx)
	if snap.AnchorTransactions["pending"] != 2 || snap.AnchorTransactions["reverted"] != 0 || len(firing(snap)) != 0 {
		t.Fatalf("pending anchors: %+v", snap)
	}

	// One transaction fails on chain, the other waits above the finalized head.
	var txFirst, txSecond audit.AnchorTransaction
	tracked, err := store.TrackedAnchorTransactions(ctx, policy.LocalAdapterID)
	if err != nil || len(tracked) != 2 {
		t.Fatalf("tracked %+v err=%v", tracked, err)
	}
	for _, tt := range tracked {
		if tt.Transaction.TransactionReference == *first.TransactionReference {
			txFirst = tt.Transaction
		} else {
			txSecond = tt.Transaction
		}
	}
	trusted.include(txFirst, first.CommitmentID, first.ChainCommitmentSHA256, 40, 1)
	trusted.include(txSecond, second.CommitmentID, second.ChainCommitmentSHA256, 41, 0)
	trusted.finalized = 39
	reconcile()
	b.clock.Advance(10 * time.Second)
	snap = ops.Evaluate(ctx)
	if snap.AnchorTransactions["reverted"] != 1 || snap.AnchorTransactions["pending"] != 1 || !firing(snap)[AlertAnchorReverted] || firing(snap)[AlertAnchorPendingTooLong] {
		t.Fatalf("reverted anchor: %+v", snap)
	}

	// A transaction pending past the threshold fires the stuck alert; finality clears it.
	b.clock.Advance(3 * time.Hour)
	if snap = ops.Evaluate(ctx); !firing(snap)[AlertAnchorPendingTooLong] || snap.AnchorOldestPendingSeconds == nil {
		t.Fatalf("stuck pending anchor: %+v", snap)
	}
	trusted.finalized, independent.finalized = 45, 45
	independent.include(txFirst, first.CommitmentID, first.ChainCommitmentSHA256, 40, 1)
	reconcile()
	reconcile()
	b.clock.Advance(10 * time.Second)
	snap = ops.Evaluate(ctx)
	if snap.AnchorTransactions["finalized"] != 1 || snap.AnchorTransactions["pending"] != 0 || firing(snap)[AlertAnchorPendingTooLong] {
		t.Fatalf("pending anchor did not recover: %+v", snap)
	}
	if !firing(snap)[AlertAnchorReverted] {
		t.Fatal("a reverted anchor stops alerting only when its newest observation changes")
	}
}

func TestOpsHealthCountsFailedAggregationsInTheWindow(t *testing.T) {
	b := newRoundBed(t)
	ctx := context.Background()
	ops, err := NewOpsHealthService(b.repo, nil, "", OpsThresholds{RoundFailures: 1})
	if err != nil {
		t.Fatal(err)
	}
	if snap := ops.Evaluate(ctx); snap.AggregationFailures == nil || *snap.AggregationFailures != 0 || firing(snap)[AlertRoundFailures] {
		t.Fatalf("no rounds: %+v", snap)
	}
	round := b.round("round:ops-empty")
	if _, _, err := b.repo.OpenRound(ctx, round, b.actor); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Hour)
	if _, _, err := b.repo.AggregateRound(ctx, round.RoundID, b.publisher, b.actor); !errors.Is(err, federated.ErrNoUpdates) {
		t.Fatalf("failed aggregation setup: %v", err)
	}
	if snap := ops.Evaluate(ctx); snap.AggregationFailures == nil || *snap.AggregationFailures != 1 || !firing(snap)[AlertRoundFailures] {
		t.Fatalf("failed round: %+v", snap)
	}
	b.clock.Advance(25 * time.Hour)
	if snap := ops.Evaluate(ctx); *snap.AggregationFailures != 0 || firing(snap)[AlertRoundFailures] {
		t.Fatalf("round failure alert did not age out: %+v", snap)
	}
}
