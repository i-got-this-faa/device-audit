package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
)

// TestOpsAdmissionRefusalsAreObservableAndAlert drives a real limiter past its
// queue and checks the metrics, the administrator view and the alert.
func TestOpsAdmissionRefusalsAreObservableAndAlert(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	ops, err := NewOpsHealthService(b.repo, b.admin, opsTestToken, OpsThresholds{AdmissionRefusals: 4})
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.AddAdmission(nil); err == nil {
		t.Fatal("a nil limiter was registered")
	}
	evidence := newTestLimiter(t, AdmissionEvidence, 1, 0, 0)
	query := newTestLimiter(t, AdmissionQuery, 2, 3, time.Second)
	for _, l := range []*AdmissionLimiter{evidence, query} {
		if err := ops.AddAdmission(l); err != nil {
			t.Fatal(err)
		}
	}
	if err := ops.AddAdmission(newTestLimiter(t, AdmissionEvidence, 1, 0, 0)); err == nil {
		t.Fatal("a second limiter for one class was registered")
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, Ops: ops}).Handler()

	// Idle: the limits are exported, nothing is refused, the alert is quiet.
	snap := ops.Evaluate(ctx)
	if len(snap.Admission) != 2 || snap.AdmissionRefusalsInWindow != 0 || firing(snap)[AlertAdmissionOverload] {
		t.Fatalf("idle: %+v", snap)
	}
	m := scrape(t, handler, "/metrics", opsTestToken, http.StatusOK)
	for _, want := range []string{`device_audit_admission_limit{class="evidence",kind="in_flight"} 1`, `device_audit_admission_limit{class="query",kind="queue"} 3`,
		`device_audit_admission_refused_total{class="evidence",cause="queue_full"} 0`, `device_audit_alert_firing{alert="admission_overload",severity="warning"} 0`} {
		if !strings.Contains(m, want) {
			t.Fatalf("metrics lack %q:\n%s", want, m)
		}
	}

	// Hold the only evidence slot, then refuse four requests.
	hold, _ := evidence.Acquire(ctx)
	for range 4 {
		if _, cause := evidence.Acquire(ctx); cause != AdmissionQueueFull {
			t.Fatalf("cause %q", cause)
		}
	}
	b.clock.Advance(10 * time.Second)
	snap = ops.Evaluate(ctx)
	if snap.AdmissionRefusalsInWindow != 4 || !firing(snap)[AlertAdmissionOverload] {
		t.Fatalf("overload: %+v", snap)
	}
	m = scrape(t, handler, "/metrics", opsTestToken, http.StatusOK)
	for _, want := range []string{`device_audit_admission_in_flight{class="evidence"} 1`, `device_audit_admission_refused_total{class="evidence",cause="queue_full"} 4`,
		`device_audit_alert_firing{alert="admission_overload",severity="warning"} 1`} {
		if !strings.Contains(m, want) {
			t.Fatalf("metrics lack %q:\n%s", want, m)
		}
	}
	if strings.Contains(m, "device:") {
		t.Fatalf("metrics leak an identifier:\n%s", m)
	}
	admin, _ := b.addSession(t, "admin:ops-admission", auth.RoleAdmin, 0)
	r := httptest.NewRequest(http.MethodGet, "/console/api/ops/health", nil)
	r.Header.Set("Cookie", "__Host-device-audit-session="+admin)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"admission_refusals_in_window":4`) {
		t.Fatalf("administrator view: %d %s", w.Code, w.Body.String())
	}

	// The alert stays while the window holds the refusals, then recovers.
	hold()
	b.clock.Advance(4 * time.Minute)
	if !firing(ops.Evaluate(ctx))[AlertAdmissionOverload] {
		t.Fatal("alert cleared before the window passed")
	}
	b.clock.Advance(2 * time.Minute)
	if snap := ops.Evaluate(ctx); firing(snap)[AlertAdmissionOverload] || snap.AdmissionRefusalsInWindow != 0 {
		t.Fatalf("alert did not recover: %+v", snap)
	}

	// Without limiters the alert never fires and no admission series appear.
	bare, err := NewOpsHealthService(b.repo, b.admin, opsTestToken, OpsThresholds{})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	bare.Register(mux)
	if m := scrape(t, mux, "/metrics", opsTestToken, http.StatusOK); strings.Contains(m, "device_audit_admission_") {
		t.Fatalf("limiter-less service exports admission series:\n%s", m)
	}
}

// TestAPIAdmissionCoversOnlyEnrollmentAndConsoleReads checks the routing of the
// limiters: health, metrics and administrator writes are never refused for load.
func TestAPIAdmissionCoversOnlyEnrollmentAndConsoleReads(t *testing.T) {
	b := newEnrollmentTestBed(t)
	enrollment := newTestLimiter(t, AdmissionEnrollment, 1, 0, 0)
	query := newTestLimiter(t, AdmissionQuery, 1, 0, 0)
	ops, err := NewOpsHealthService(b.repo, b.admin, opsTestToken, OpsThresholds{})
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := NewAlertService(b.repo, b.admin, alertsTestToken)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, Ops: ops, Alerts: alerts, EnrollmentAdmission: enrollment, QueryAdmission: query}).Handler()
	holdEnrollment, _ := enrollment.Acquire(context.Background())
	holdQuery, _ := query.Acquire(context.Background())
	defer holdEnrollment()
	defer holdQuery()
	status := func(method, path string) int {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w.Code
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/v1/enrollment"}, {http.MethodPost, "/v1/enrollment/challenges"},
		{http.MethodGet, "/v1/enrollment/install.sh"}, {http.MethodGet, "/i/ABCDE-12345"},
		{http.MethodGet, "/console/api/devices"}, {http.MethodGet, "/console/api/devices/x/history"},
		{http.MethodGet, "/console/api/alerts"}, {http.MethodGet, "/v1/notifications"},
	} {
		if got := status(c.method, c.path); got != http.StatusServiceUnavailable {
			t.Errorf("%s %s with a full limiter: %d, want 503", c.method, c.path, got)
		}
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/readyz"}, {http.MethodGet, "/healthz"}, {http.MethodGet, "/console/api/ops/health"},
		{http.MethodPost, "/console/api/audit-evidence"}, {http.MethodPost, "/console/api/alerts/1/acknowledge"},
	} {
		if got := status(c.method, c.path); got == http.StatusServiceUnavailable {
			t.Errorf("%s %s was refused for load", c.method, c.path)
		}
	}
	if s, _ := query.Stats(); s.RejectedFull != 4 {
		t.Errorf("query refusals %d, want 4", s.RejectedFull)
	}
}
