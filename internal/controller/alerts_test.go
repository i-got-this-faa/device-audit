package controller

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

const alertsTestToken = "notifications-test-token-0123456789"

func metricPct(v float64) *contracts.MetricV2 {
	return &contracts.MetricV2{Value: &v, Unit: "percent"}
}

func metricMWh(v float64) *contracts.MetricV2 {
	return &contracts.MetricV2{Value: &v, Unit: "milliwatt_hours"}
}

func batteryCondition(id string, full, design float64) *contracts.ConditionV1 {
	return &contracts.ConditionV1{
		SchemaVersion: contracts.ConditionV1Version,
		Batteries: []contracts.BatteryConditionV1{{
			ID:                 id,
			FullChargeCapacity: metricMWh(full),
			DesignCapacity:     metricMWh(design),
		}},
		Storage: []contracts.StorageConditionV1{},
	}
}

func TestAlertEvaluatorSilentNeverReportedAndNoFlapping(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	const (
		devSilent = "device:alert-silent"
		devNever  = "device:alert-never"
	)
	keysSilent := enrollTestDevice(t, b, devSilent)
	keysNever := enrollTestDevice(t, b, devNever)
	if _, err := b.repo.RenameDevice(ctx, devSilent, "lab-a-001", "https://id.example.test", "admin:alerts"); err != nil {
		t.Fatal(err)
	}

	// Send initial telemetry for devSilent; devNever stays silent since enrollment.
	acceptTelemetrySample(t, b, devSilent, keysSilent, 2, b.clock.Now().Add(time.Minute), nil)

	eval, err := NewAlertEvaluator(b.repo, AlertEvaluatorConfig{})
	if err != nil {
		t.Fatal(err)
	}

	// At +20 minutes (past the console's 15m offline display threshold, well below 1h/24h):
	// neither device_never_reported nor device_silent may open.
	b.clock.Advance(20 * time.Minute)
	res, err := eval.EvaluateOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Opened != 0 {
		t.Fatalf("opened %d alerts too early at +20m", res.Opened)
	}

	// At +65 minutes total since enrollment: devNever (>1h) opens device_never_reported;
	// devSilent (<24h) is still quiet because laptops sleep.
	b.clock.Advance(46 * time.Minute)
	res, err = eval.EvaluateOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Opened != 1 {
		t.Fatalf("at +66m: opened=%d want 1", res.Opened)
	}
	page, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 1 || page.Alerts[0].Kind != contracts.AlertKindDeviceNeverReported || *page.Alerts[0].DeviceID != devNever {
		t.Fatalf("unexpected open alerts at +66m: %+v", page.Alerts)
	}

	// Advance past 24h since devSilent's sample -> device_silent opens.
	b.clock.Advance(24 * time.Hour)
	res, err = eval.EvaluateOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Opened != 1 || res.Refreshed != 1 {
		t.Fatalf("at +25h: %+v, want opened=1 refreshed=1", res)
	}
	page, err = b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindDeviceSilent, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 1 || page.Alerts[0].DeviceName == nil || *page.Alerts[0].DeviceName != "lab-a-001" {
		t.Fatalf("device_silent alert missing device_name: %+v", page.Alerts)
	}
	silentAlertID := page.Alerts[0].ID

	// Recovery pass 1: devSilent and devNever both report fresh telemetry.
	// Anti-flapping: a single clear pass MUST NOT resolve yet.
	acceptTelemetrySample(t, b, devSilent, keysSilent, 3, b.clock.Now().Add(time.Second), nil)
	acceptTelemetrySample(t, b, devNever, keysNever, 2, b.clock.Now().Add(time.Second), nil)
	b.clock.Advance(time.Minute)
	res, err = eval.EvaluateOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Resolved != 0 {
		t.Fatalf("resolved %d alerts after only 1 clear pass (anti-flapping broken)", res.Resolved)
	}

	// Flap devSilent back past 24h before the second clear pass -> clear_streak
	// must reset to 0 and keep the same alert ID open without emitting a new event.
	// (Meanwhile devNever's device_never_reported resolves on its 2nd clear pass
	// and opens device_silent after 25h without another sample.)
	b.clock.Advance(25 * time.Hour)
	res, err = eval.EvaluateOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Refreshed != 1 || res.Opened != 1 || res.Resolved != 1 {
		t.Fatalf("flap pass unexpected counts: %+v", res)
	}
	// Check devSilent kept its exact same open alert ID.
	silentPage, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindDeviceSilent, DeviceID: devSilent, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(silentPage.Alerts) != 1 || silentPage.Alerts[0].ID != silentAlertID {
		t.Fatalf("flapping replaced silent alert %d with %+v", silentAlertID, silentPage.Alerts)
	}

	// Now recover devSilent cleanly on TWO consecutive passes.
	acceptTelemetrySample(t, b, devSilent, keysSilent, 4, b.clock.Now().Add(time.Second), nil)
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	// Still open after 1 clear pass.
	silentPage, err = b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindDeviceSilent, DeviceID: devSilent, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(silentPage.Alerts) != 1 {
		t.Fatalf("silent alert resolved after only 1 pass after flap reset")
	}

	// Second consecutive clear pass resolves it.
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	silentPage, err = b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindDeviceSilent, DeviceID: devSilent, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(silentPage.Alerts) != 0 {
		t.Fatalf("silent alert stayed open after 2 consecutive clear passes: %+v", silentPage.Alerts)
	}
	resolvedPage, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "resolved", Kind: contracts.AlertKindDeviceSilent, DeviceID: devSilent, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(resolvedPage.Alerts) != 1 || resolvedPage.Alerts[0].ID != silentAlertID || resolvedPage.Alerts[0].ResolvedAt == nil {
		t.Fatalf("resolved silent alert = %+v", resolvedPage.Alerts)
	}
}

func TestAlertEvaluatorComponentConditionAndRevokedDevice(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	const (
		devWear    = "device:alert-wear"
		devRevoked = "device:alert-revoked"
	)
	keysWear := enrollTestDevice(t, b, devWear)
	_ = enrollTestDevice(t, b, devRevoked)

	// Revoke devRevoked before it ever reports; even past 24h it must NEVER open an alert.
	if _, _, err := b.repo.RevokeDevice(ctx, contracts.DeviceRevocationRequestV1{
		SchemaVersion:   contracts.DeviceRevocationRequestV1Version,
		DeviceID:        devRevoked,
		ReasonReference: "INC-REV-1",
	}, "https://id.example.test", "admin:alerts"); err != nil {
		t.Fatal(err)
	}

	// Report a degraded battery (70% capacity) on devWear.
	acceptTelemetrySampleWithCondition(t, b, devWear, keysWear, 2, b.clock.Now().Add(time.Minute), nil, batteryCondition("bat0", 35000, 50000))
	eval, err := NewAlertEvaluator(b.repo, AlertEvaluatorConfig{})
	if err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(2 * time.Hour)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	page, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 1 || page.Alerts[0].Kind != contracts.AlertKindComponentDegraded ||
		page.Alerts[0].Severity != contracts.AlertSeverityWarning ||
		page.Alerts[0].Component == nil || *page.Alerts[0].Component != "battery:bat0" {
		t.Fatalf("expected one component_degraded alert on battery:bat0, got %+v", page.Alerts)
	}

	// Battery degrades further to critical (50% capacity): component_critical opens.
	acceptTelemetrySampleWithCondition(t, b, devWear, keysWear, 3, b.clock.Now().Add(time.Minute), nil, batteryCondition("bat0", 25000, 50000))
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	critPage, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindComponentCritical, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(critPage.Alerts) != 1 || critPage.Alerts[0].Severity != contracts.AlertSeverityCritical {
		t.Fatalf("expected component_critical alert, got %+v", critPage.Alerts)
	}

	// Revoking devWear resolves its open alerts immediately without waiting to flap.
	if _, _, err := b.repo.RevokeDevice(ctx, contracts.DeviceRevocationRequestV1{
		SchemaVersion:   contracts.DeviceRevocationRequestV1Version,
		DeviceID:        devWear,
		ReasonReference: "INC-REV-2",
	}, "https://id.example.test", "admin:alerts"); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	openPage, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(openPage.Alerts) != 0 {
		t.Fatalf("revoked device still had open alerts: %+v", openPage.Alerts)
	}
}

func TestAlertEvaluatorTwoReplicasAtOnceAndBoundedPasses(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	for i := 1; i <= 3; i++ {
		enrollTestDevice(t, b, fmt.Sprintf("device:replica-%02d", i))
	}
	b.clock.Advance(2 * time.Hour)

	eval1, err := NewAlertEvaluator(b.repo, AlertEvaluatorConfig{PageSize: 2, MaxPerPass: 2})
	if err != nil {
		t.Fatal(err)
	}
	eval2, err := NewAlertEvaluator(b.repo, AlertEvaluatorConfig{PageSize: 2, MaxPerPass: 2})
	if err != nil {
		t.Fatal(err)
	}

	// Synchronize so eval1 holds the advisory lock while eval2 tries to run.
	locked := make(chan struct{})
	release := make(chan struct{})
	eval1.afterLock = func(context.Context) {
		close(locked)
		<-release
	}

	var wg sync.WaitGroup
	var res1, res2 AlertEvalResult
	var err1, err2 error
	wg.Add(1)
	go func() {
		defer wg.Done()
		res1, err1 = eval1.EvaluateOnce(ctx)
	}()
	<-locked
	res2, err2 = eval2.EvaluateOnce(ctx)
	close(release)
	wg.Wait()

	if err1 != nil || err2 != nil {
		t.Fatalf("concurrent evaluators failed: err1=%v err2=%v", err1, err2)
	}
	if !res2.SkippedLocked {
		t.Fatalf("second replica should skip while first holds advisory lock: res2=%+v", res2)
	}
	if res1.DevicesEvaluated != 2 || !res1.HasMore || res1.Opened != 2 {
		t.Fatalf("bounded pass 1 unexpected: %+v", res1)
	}

	// Second pass picks up the remaining 3rd device without touching the first 2 devices' alerts.
	eval1.afterLock = nil
	resNext, err := eval1.EvaluateOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if resNext.DevicesEvaluated != 1 || resNext.HasMore || resNext.Opened != 1 || resNext.Resolved != 0 {
		t.Fatalf("bounded pass 2 unexpected: %+v", resNext)
	}
	page, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if page.OpenCount != 3 || len(page.Alerts) != 3 {
		t.Fatalf("expected 3 unique open alerts across bounded passes, got %+v", page)
	}
}

func TestAlertEvaluatorDatabaseFailureDoesNotOpenOrResolveAlerts(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	const dev = "device:alert-dbfail"
	keys := enrollTestDevice(t, b, dev)
	acceptTelemetrySampleWithCondition(t, b, dev, keys, 2, b.clock.Now().Add(time.Minute), nil, batteryCondition("bat0", 25000, 50000))

	ops, err := NewOpsHealthService(b.repo, b.admin, opsTestToken, OpsThresholds{})
	if err != nil {
		t.Fatal(err)
	}
	relayDown := &toggle{}
	relayDown.down.Store(true)
	if err := ops.AddProbe(OpsDependencyRelay, relayDown.probe); err != nil {
		t.Fatal(err)
	}
	dbDown := &toggle{}
	realPing := ops.probes[OpsDependencyDatabase]
	if err := ops.AddProbe(OpsDependencyDatabase, func(ctx context.Context) error {
		if err := dbDown.probe(ctx); err != nil {
			return err
		}
		return realPing(ctx)
	}); err != nil {
		t.Fatal(err)
	}

	eval, err := NewAlertEvaluator(b.repo, AlertEvaluatorConfig{Ops: ops})
	if err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(10 * time.Second)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	openBefore, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(openBefore.Alerts) != 2 {
		t.Fatalf("want 2 open alerts (component_critical + controller_ops), got %+v", openBefore.Alerts)
	}

	// Inject database read failures on both condition assessment and ops DB probe,
	// and run THREE passes: neither alert may be resolved and no new alert may open.
	eval.assessCondition = func(context.Context, string, time.Time) (health.ConditionAssessment, error) {
		return health.ConditionAssessment{}, ErrRepositoryUnavailable
	}
	dbDown.down.Store(true)
	for range 3 {
		b.clock.Advance(10 * time.Second)
		res, err := eval.EvaluateOnce(ctx)
		if err != nil {
			t.Fatalf("device/ops sub-failures should record Failed without crashing: %v", err)
		}
		if res.Opened != 0 || res.Resolved != 0 || res.Failed != 2 {
			t.Fatalf("during DB failure pass: %+v, want opened=0 resolved=0 failed=2", res)
		}
	}

	openAfter, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(openAfter.Alerts) != 2 {
		t.Fatalf("DB failure altered open alerts: %+v", openAfter.Alerts)
	}

	// Verify clear_streak stayed 0 so a future single clear pass doesn't prematurely resolve.
	var maxStreak int
	if err := b.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(clear_streak), 0) FROM alerts WHERE deployment_id=$1`, b.repo.deploymentID).Scan(&maxStreak); err != nil {
		t.Fatal(err)
	}
	if maxStreak != 0 {
		t.Fatalf("DB failure incremented clear_streak to %d", maxStreak)
	}
}

func TestNotificationsCursorOrderingWithLateCommit(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	const (
		devA = "device:late-a"
		devB = "device:late-b"
	)
	enrollTestDevice(t, b, devA)
	enrollTestDevice(t, b, devB)

	now := b.clock.Now().UTC().Truncate(time.Microsecond)

	// Start tx1 and insert alert + alert_event, pausing BEFORE commit.
	tx1, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx1.Rollback()
	var alert1 int64
	if err := tx1.QueryRowContext(ctx, `INSERT INTO alerts
		(deployment_id, kind, severity, device_id, summary, opened_at, last_seen_at)
		VALUES ($1, 'device_silent', 'warning', $2, 'late tx1', $3, $3) RETURNING id`,
		b.repo.deploymentID, devA, now).Scan(&alert1); err != nil {
		t.Fatal(err)
	}
	var event1 int64
	if err := tx1.QueryRowContext(ctx, `INSERT INTO alert_events
		(deployment_id, alert_id, event_type, kind, severity, device_id, summary, opened_at, occurred_at)
		VALUES ($1, $2, 'opened', 'device_silent', 'warning', $3, 'late tx1', $4, $4) RETURNING id`,
		b.repo.deploymentID, alert1, devA, now).Scan(&event1); err != nil {
		t.Fatal(err)
	}

	// Start tx2 concurrently attempting to insert and commit a second event
	// while tx1 is still open. Because alert_event_sequences serializes event ID
	// assignment per deployment until commit, tx2 cannot commit ahead of tx1.
	tx2Started := make(chan struct{})
	tx2Done := make(chan error, 1)
	var alert2, event2 int64
	go func() {
		tx2, err := b.db.BeginTx(ctx, nil)
		if err != nil {
			tx2Done <- err
			return
		}
		defer tx2.Rollback()
		if err := tx2.QueryRowContext(ctx, `INSERT INTO alerts
			(deployment_id, kind, severity, device_id, summary, opened_at, last_seen_at)
			VALUES ($1, 'device_silent', 'warning', $2, 'fast tx2', $3, $3) RETURNING id`,
			b.repo.deploymentID, devB, now).Scan(&alert2); err != nil {
			tx2Done <- err
			return
		}
		close(tx2Started)
		if err := tx2.QueryRowContext(ctx, `INSERT INTO alert_events
			(deployment_id, alert_id, event_type, kind, severity, device_id, summary, opened_at, occurred_at)
			VALUES ($1, $2, 'opened', 'device_silent', 'warning', $3, 'fast tx2', $4, $4) RETURNING id`,
			b.repo.deploymentID, alert2, devB, now).Scan(&event2); err != nil {
			tx2Done <- err
			return
		}
		tx2Done <- tx2.Commit()
	}()
	<-tx2Started
	// Give tx2 a moment to reach the event trigger while tx1 is still open.
	time.Sleep(50 * time.Millisecond)

	// Poll while tx1 is uncommitted: reader must not see tx2 ahead of tx1.
	poll1, err := b.repo.ListNotifications(ctx, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(poll1.Events) != 0 {
		t.Fatalf("poller returned %d events while earlier tx1 was uncommitted: %+v", len(poll1.Events), poll1.Events)
	}

	// Commit tx1; tx2 now unblocks and commits with a strictly greater event ID.
	if err := tx1.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-tx2Done; err != nil {
		t.Fatalf("tx2 failed: %v", err)
	}
	if event2 <= event1 {
		t.Fatalf("expected event2 (%d) > event1 (%d)", event2, event1)
	}

	// Next poll receives both events in strict monotonic order, nothing skipped.
	poll2, err := b.repo.ListNotifications(ctx, poll1.Cursor, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(poll2.Events) != 2 || poll2.Events[0].ID != event1 || poll2.Events[1].ID != event2 ||
		poll2.Events[0].AlertID != alert1 || poll2.Events[1].AlertID != alert2 {
		t.Fatalf("after both commits, got events %+v want [%d, %d]", poll2.Events, alert1, alert2)
	}

	// Polling again with poll2.Cursor returns 0 events (no duplicates).
	poll3, err := b.repo.ListNotifications(ctx, poll2.Cursor, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(poll3.Events) != 0 || poll3.Cursor != poll2.Cursor {
		t.Fatalf("duplicate or shifted cursor on idle poll: %+v", poll3)
	}
}

func TestAlertConsoleAndNotificationHTTPBoundaries(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	const dev = "device:alert-http"
	enrollTestDevice(t, b, dev)
	if _, err := b.repo.RenameDevice(ctx, dev, "front-desk-01", "https://id.example.test", "admin:alerts"); err != nil {
		t.Fatal(err)
	}

	ops, err := NewOpsHealthService(b.repo, b.admin, opsTestToken, OpsThresholds{})
	if err != nil {
		t.Fatal(err)
	}
	relayDown := &toggle{}
	relayDown.down.Store(true)
	if err := ops.AddProbe(OpsDependencyRelay, relayDown.probe); err != nil {
		t.Fatal(err)
	}

	eval, err := NewAlertEvaluator(b.repo, AlertEvaluatorConfig{Ops: ops})
	if err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(2 * time.Hour)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}

	// Token length enforcement & absent route when unset.
	if _, err := NewAlertService(b.repo, b.admin, "too-short"); err == nil {
		t.Fatal("accepted notifications token shorter than 24 bytes")
	}
	unsetSvc, err := NewAlertService(b.repo, b.admin, "")
	if err != nil {
		t.Fatal(err)
	}
	unsetHandler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, Alerts: unsetSvc}).Handler()
	if w := httptest.NewRecorder(); func() int {
		unsetHandler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/notifications", nil))
		return w.Code
	}() != http.StatusNotFound {
		t.Fatal("GET /v1/notifications must be 404 when token is unset")
	}

	alertSvc, err := NewAlertService(b.repo, b.admin, alertsTestToken)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, Ops: ops, Alerts: alertSvc}).Handler()

	viewerCookie, viewerCSRF := b.addSession(t, "viewer:alerts", auth.RoleViewer, 0)
	staleCookie, staleCSRF := b.addSession(t, "admin:alerts-stale", auth.RoleAdmin, 6*time.Minute)
	adminCookie, adminCSRF := b.addSession(t, "admin:alerts-fresh", auth.RoleAdmin, 0)

	call := func(method, target, cookie, csrf, origin, bearer, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// Viewer sees device alert, does NOT see controller_ops, and gets 403 when asking for controller_ops.
	w := call(http.MethodGet, "/console/api/alerts", viewerCookie, "", "", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("viewer list alerts: %d %s", w.Code, w.Body.String())
	}
	var viewerPage contracts.AlertPageV1
	if err := json.Unmarshal(w.Body.Bytes(), &viewerPage); err != nil {
		t.Fatal(err)
	}
	if viewerPage.OpenCount != 1 || len(viewerPage.Alerts) != 1 || viewerPage.Alerts[0].Kind != contracts.AlertKindDeviceNeverReported {
		t.Fatalf("viewer saw unexpected alerts: %+v", viewerPage)
	}
	if w := call(http.MethodGet, "/console/api/alerts?kind=controller_ops", viewerCookie, "", "", "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("viewer requesting kind=controller_ops got %d, want 403", w.Code)
	}

	// Admin sees both device alert and controller_ops alert.
	w = call(http.MethodGet, "/console/api/alerts", adminCookie, "", "", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("admin list alerts: %d %s", w.Code, w.Body.String())
	}
	var adminPage contracts.AlertPageV1
	if err := json.Unmarshal(w.Body.Bytes(), &adminPage); err != nil {
		t.Fatal(err)
	}
	if adminPage.OpenCount != 2 || len(adminPage.Alerts) != 2 {
		t.Fatalf("admin saw unexpected alerts: %+v", adminPage)
	}

	// Cursor paging on GET /console/api/alerts with limit=1.
	w1 := call(http.MethodGet, "/console/api/alerts?limit=1", adminCookie, "", "", "", "")
	var p1 contracts.AlertPageV1
	if err := json.Unmarshal(w1.Body.Bytes(), &p1); err != nil {
		t.Fatal(err)
	}
	if len(p1.Alerts) != 1 || p1.NextAfter == nil {
		t.Fatalf("page 1 = %+v", p1)
	}
	w2 := call(http.MethodGet, "/console/api/alerts?limit=1&after="+*p1.NextAfter, adminCookie, "", "", "", "")
	var p2 contracts.AlertPageV1
	if err := json.Unmarshal(w2.Body.Bytes(), &p2); err != nil {
		t.Fatal(err)
	}
	if len(p2.Alerts) != 1 || p2.NextAfter != nil || p2.Alerts[0].ID == p1.Alerts[0].ID {
		t.Fatalf("page 2 = %+v", p2)
	}

	// Acknowledge authorization boundaries: viewer 403, stale admin 403, missing CSRF 403, foreign Origin 403, fresh admin 200.
	alertIDStr := strconv.FormatInt(viewerPage.Alerts[0].ID, 10)
	ackPath := "/console/api/alerts/" + alertIDStr + "/acknowledge"
	const origin = "https://console.example.test"
	for _, tc := range []struct {
		name              string
		cookie, csrf, org string
		want              int
	}{
		{"anonymous", "", "", "", http.StatusUnauthorized},
		{"viewer", viewerCookie, viewerCSRF, origin, http.StatusForbidden},
		{"stale admin", staleCookie, staleCSRF, origin, http.StatusForbidden},
		{"fresh admin without csrf", adminCookie, "", origin, http.StatusForbidden},
		{"fresh admin foreign origin", adminCookie, adminCSRF, "https://evil.example.test", http.StatusForbidden},
	} {
		if w := call(http.MethodPost, ackPath, tc.cookie, tc.csrf, tc.org, "", `{}`); w.Code != tc.want {
			t.Errorf("acknowledge %s: got %d, want %d: %s", tc.name, w.Code, tc.want, w.Body.String())
		}
	}

	w = call(http.MethodPost, ackPath, adminCookie, adminCSRF, origin, "", `{}`)
	if w.Code != http.StatusOK {
		t.Fatalf("fresh admin acknowledge: %d %s", w.Code, w.Body.String())
	}
	var ackResp contracts.AlertAcknowledgeResponseV1
	if err := json.Unmarshal(w.Body.Bytes(), &ackResp); err != nil {
		t.Fatal(err)
	}
	if ackResp.Alert.State != contracts.AlertStateAcknowledged || ackResp.Alert.AcknowledgedBy == nil || *ackResp.Alert.AcknowledgedBy != "admin:alerts-fresh" {
		t.Fatalf("unexpected acknowledge response: %+v", ackResp)
	}
	// Idempotent second acknowledge returns 200 without duplicating notification events.
	if w := call(http.MethodPost, ackPath, adminCookie, adminCSRF, origin, "", ``); w.Code != http.StatusOK {
		t.Fatalf("repeat acknowledge: %d %s", w.Code, w.Body.String())
	}

	// Notification API token checks: missing and wrong token return 401 with WWW-Authenticate.
	for _, tc := range []struct{ name, token string }{
		{"missing token", ""},
		{"wrong token", "wrong-notifications-token-0123456789"},
	} {
		w := call(http.MethodGet, "/v1/notifications", "", "", "", tc.token, "")
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s: code=%d www-auth=%q", tc.name, w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}

	// Valid token returns opened + acknowledged events in order, and NEVER includes user identities.
	w = call(http.MethodGet, "/v1/notifications?limit=10", "", "", "", alertsTestToken, "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /v1/notifications: %d %s", w.Code, w.Body.String())
	}
	rawNotif := w.Body.String()
	if strings.Contains(rawNotif, "admin:alerts-fresh") || strings.Contains(rawNotif, "acknowledged_by") || strings.Contains(rawNotif, "id.example.test") {
		t.Fatalf("notification API leaked user identity: %s", rawNotif)
	}
	var notifPage contracts.NotificationPageV1
	if err := json.Unmarshal(w.Body.Bytes(), &notifPage); err != nil {
		t.Fatal(err)
	}
	// Expect 2 opened events (device + ops) + 1 acknowledged event (repeat ack did not duplicate).
	if len(notifPage.Events) != 3 || notifPage.Events[2].EventType != contracts.AlertEventAcknowledged {
		t.Fatalf("unexpected notification events: %+v", notifPage.Events)
	}

	// Bad cursor or limit returns 400.
	for _, bad := range []string{"/v1/notifications?after=bad", "/v1/notifications?after=01", "/v1/notifications?after=-1", "/v1/notifications?limit=0", "/v1/notifications?limit=101", "/v1/notifications?extra=1"} {
		if w := call(http.MethodGet, bad, "", "", "", alertsTestToken, ""); w.Code != http.StatusBadRequest {
			t.Errorf("GET %s: got %d, want 400", bad, w.Code)
		}
	}

	// Resolve device alert via revocation -> acknowledging a resolved alert returns 409.
	if _, _, err := b.repo.RevokeDevice(ctx, contracts.DeviceRevocationRequestV1{
		SchemaVersion:   contracts.DeviceRevocationRequestV1Version,
		DeviceID:        dev,
		ReasonReference: "INC-REV-HTTP",
	}, "https://id.example.test", "admin:alerts"); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if w := call(http.MethodPost, ackPath, adminCookie, adminCSRF, origin, "", `{}`); w.Code != http.StatusConflict {
		t.Fatalf("acknowledge resolved alert: got %d, want 409: %s", w.Code, w.Body.String())
	}
	// Poller advancing from previous cursor gets ONLY the newly emitted resolved event.
	w = call(http.MethodGet, "/v1/notifications?after="+notifPage.Cursor+"&limit=10", "", "", "", alertsTestToken, "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /v1/notifications after cursor: %d %s", w.Code, w.Body.String())
	}
	var nextNotif contracts.NotificationPageV1
	if err := json.Unmarshal(w.Body.Bytes(), &nextNotif); err != nil {
		t.Fatal(err)
	}
	if len(nextNotif.Events) != 1 || nextNotif.Events[0].EventType != contracts.AlertEventResolved {
		t.Fatalf("expected 1 resolved event after cursor, got %+v", nextNotif.Events)
	}
}

func TestAlertEvaluatorMixedCasePagingUsesConsistentCollation(t *testing.T) {
	if !strings.Contains(alertListDevicePageQuery, `d.device_id COLLATE "C" > $2 COLLATE "C"`) ||
		!strings.Contains(alertListDevicePageQuery, `ORDER BY d.device_id COLLATE "C" ASC`) {
		t.Fatalf("listDevicePage query must use COLLATE \"C\" in both predicate and ORDER BY:\n%s", alertListDevicePageQuery)
	}

	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	// Under en_US.utf8, 'dev-B' > 'dev-a' is true, whereas under C collation
	// 'dev-B' < 'dev-a'. Enroll mixed-case IDs so a collation mismatch across
	// page boundaries skips or repeats devices.
	ids := []string{"device:dev-a", "device:dev-B", "device:dev-c", "device:dev-A"}
	for _, id := range ids {
		enrollTestDevice(t, b, id)
	}
	b.clock.Advance(2 * time.Hour)

	eval, err := NewAlertEvaluator(b.repo, AlertEvaluatorConfig{PageSize: 1, MaxPerPass: 2})
	if err != nil {
		t.Fatal(err)
	}

	// Verify listDevicePage itself walks all 4 IDs in exact C collation order without skipping or repeating.
	wantOrder := []string{"device:dev-A", "device:dev-B", "device:dev-a", "device:dev-c"}
	var gotOrder []string
	cursor := ""
	for {
		rows, hasMore, err := eval.listDevicePage(ctx, cursor, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 {
			t.Fatalf("expected 1 device per page, got %d", len(rows))
		}
		gotOrder = append(gotOrder, rows[0].DeviceID)
		cursor = rows[0].DeviceID
		if !hasMore || len(gotOrder) > len(wantOrder) {
			break
		}
	}
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("mixed-case keyset order = %v, want %v", gotOrder, wantOrder)
	}

	// Two bounded passes (MaxPerPass=2, PageSize=1) must open alerts for all 4 devices.
	res1, err := eval.EvaluateOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res1.DevicesEvaluated != 2 || !res1.HasMore || res1.Opened != 2 {
		t.Fatalf("pass 1 = %+v, want evaluated=2 hasMore=true opened=2", res1)
	}
	res2, err := eval.EvaluateOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res2.DevicesEvaluated != 2 || res2.HasMore || res2.Opened != 2 {
		t.Fatalf("pass 2 = %+v, want evaluated=2 hasMore=false opened=2", res2)
	}
	page, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if page.OpenCount != 4 || len(page.Alerts) != 4 {
		t.Fatalf("expected 4 open alerts across mixed-case devices, got %+v", page)
	}
}

func TestAlertEvaluatorHardwareChangedLifecycleAndNoSerials(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()

	const dev = "device:alert-hw"
	keys := enrollTestDevice(t, b, dev)
	acceptTelemetrySample(t, b, dev, keys, 2, b.clock.Now().Add(time.Minute), nil)

	eval, err := NewAlertEvaluator(b.repo, AlertEvaluatorConfig{})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Initial hardware identity snapshot must NOT open hardware_changed.
	h0 := hardwareFixture(t)
	h0.IncompleteTypes = []string{}
	snOrig := "SN-SECRET-DISK-001"
	snRam := "SN-SECRET-RAM-001"
	h0.Components = []contracts.HardwarePart{
		{ID: "storage:disk-0", Type: "storage", Manufacturer: "Samsung", Model: "PM9A3", Serial: contracts.HardwareSerial{Value: &snOrig}},
		{ID: "memory:dimm-1", Type: "memory", Manufacturer: "Micron", Model: "DDR5", Serial: contracts.HardwareSerial{Value: &snRam}},
	}
	if err := b.repo.AcceptHardwareIdentity(ctx, dev, h0); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	page, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindHardwareChanged, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 0 {
		t.Fatalf("initial hardware snapshot opened alert: %+v", page.Alerts)
	}

	// 2. Installing a new part alone must NOT open hardware_changed.
	hInstall := h0
	snExtra := "SN-SECRET-BAT-001"
	hInstall.Components = append(append([]contracts.HardwarePart(nil), h0.Components...),
		contracts.HardwarePart{ID: "battery:bat0", Type: "battery", Manufacturer: "LGC", Model: "51Wh", Serial: contracts.HardwareSerial{Value: &snExtra}})
	b.clock.Advance(time.Minute)
	if err := b.repo.AcceptHardwareIdentity(ctx, dev, hInstall); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	page, err = b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindHardwareChanged, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 0 {
		t.Fatalf("installed-only change opened alert: %+v", page.Alerts)
	}

	// 3. Replacing disk-0 and removing dimm-1 opens ONE hardware_changed warning
	// alert naming only component IDs and kinds, never any serial number.
	hChanged := h0
	snReplacement := "SN-SECRET-DISK-002"
	hChanged.Components = []contracts.HardwarePart{
		{ID: "storage:disk-0", Type: "storage", Manufacturer: "Samsung", Model: "PM9A3", Serial: contracts.HardwareSerial{Value: &snReplacement}},
		{ID: "battery:bat0", Type: "battery", Manufacturer: "LGC", Model: "51Wh", Serial: contracts.HardwareSerial{Value: &snExtra}},
	}
	b.clock.Advance(time.Minute)
	if err := b.repo.AcceptHardwareIdentity(ctx, dev, hChanged); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	page, err = b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindHardwareChanged, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 1 {
		t.Fatalf("expected 1 hardware_changed alert, got %+v", page.Alerts)
	}
	alert := page.Alerts[0]
	if alert.Severity != contracts.AlertSeverityWarning || alert.Component != nil {
		t.Fatalf("unexpected alert metadata: %+v", alert)
	}
	if !strings.Contains(alert.Summary, "storage:disk-0 replaced") || !strings.Contains(alert.Summary, "memory:dimm-1 removed") {
		t.Fatalf("summary missing component ID/kind: %q", alert.Summary)
	}
	for _, secret := range []string{snOrig, snRam, snReplacement, snExtra} {
		if strings.Contains(alert.Summary, secret) {
			t.Fatalf("alert summary leaked serial %q: %q", secret, alert.Summary)
		}
	}

	// 4. Stays open across multiple evaluator passes until an administrator acknowledges it.
	for range 3 {
		b.clock.Advance(time.Minute)
		if _, err := eval.EvaluateOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	page, err = b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindHardwareChanged, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Alerts) != 1 || page.Alerts[0].ID != alert.ID {
		t.Fatalf("unacknowledged hardware_changed alert did not stay open: %+v", page.Alerts)
	}

	// Verify notification feed also never leaks serials.
	notifs, err := b.repo.ListNotifications(ctx, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	notifJSON, err := json.Marshal(notifs)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{snOrig, snRam, snReplacement, snExtra} {
		if strings.Contains(string(notifJSON), secret) {
			t.Fatalf("notification feed leaked serial %q: %s", secret, string(notifJSON))
		}
	}

	// 5. Administrator acknowledges -> next evaluator pass resolves it.
	b.clock.Advance(time.Minute)
	acked, err := b.repo.AcknowledgeAlert(ctx, alert.ID, "https://id.example.test", "admin:hw")
	if err != nil {
		t.Fatal(err)
	}
	if acked.State != contracts.AlertStateAcknowledged {
		t.Fatalf("expected acknowledged state, got %+v", acked)
	}
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	openPage, err := b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindHardwareChanged, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(openPage.Alerts) != 0 {
		t.Fatalf("acknowledged hardware_changed alert did not resolve: %+v", openPage.Alerts)
	}

	// 6. Another pass with no new hardware changes does NOT reopen.
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	openPage, err = b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindHardwareChanged, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(openPage.Alerts) != 0 {
		t.Fatalf("resolved hardware_changed reopened without new change: %+v", openPage.Alerts)
	}

	// 7. A subsequent replacement opens a fresh unacknowledged alert.
	snThird := "SN-SECRET-DISK-003"
	hThird := hChanged
	hThird.Components = []contracts.HardwarePart{
		{ID: "storage:disk-0", Type: "storage", Manufacturer: "Samsung", Model: "PM9A3", Serial: contracts.HardwareSerial{Value: &snThird}},
		{ID: "battery:bat0", Type: "battery", Manufacturer: "LGC", Model: "51Wh", Serial: contracts.HardwareSerial{Value: &snExtra}},
	}
	b.clock.Advance(time.Minute)
	if err := b.repo.AcceptHardwareIdentity(ctx, dev, hThird); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	openPage, err = b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindHardwareChanged, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(openPage.Alerts) != 1 || openPage.Alerts[0].ID == alert.ID || openPage.Alerts[0].State != contracts.AlertStateOpen {
		t.Fatalf("expected fresh unacknowledged alert after new replacement, got %+v", openPage.Alerts)
	}

	// 8. A part removed after the last pass is not in the summary the
	// administrator acknowledges, so it opens another alert.
	hThird.Components = hThird.Components[:1]
	b.clock.Advance(time.Second)
	if err := b.repo.AcceptHardwareIdentity(ctx, dev, hThird); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Second)
	if _, err := b.repo.AcknowledgeAlert(ctx, openPage.Alerts[0].ID, "https://id.example.test", "admin:hw"); err != nil {
		t.Fatal(err)
	}
	b.clock.Advance(time.Minute)
	if _, err := eval.EvaluateOnce(ctx); err != nil {
		t.Fatal(err)
	}
	openPage, err = b.repo.ListAlerts(ctx, AlertListFilter{State: "open", Kind: contracts.AlertKindHardwareChanged, IncludeOps: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(openPage.Alerts) != 1 || !strings.Contains(openPage.Alerts[0].Summary, "battery:bat0 removed") || strings.Contains(openPage.Alerts[0].Summary, "storage") {
		t.Fatalf("a change made just before the acknowledgement was lost: %+v", openPage.Alerts)
	}
}

func TestAlertEvaluatorRejectsInvalidConfig(t *testing.T) {
	if _, err := NewAlertEvaluator(nil, AlertEvaluatorConfig{}); err == nil {
		t.Fatal("nil repository accepted")
	}
	if _, err := NewAlertService(nil, nil, ""); err == nil {
		t.Fatal("nil repository accepted by NewAlertService")
	}
	if !errors.Is(ErrAlertAlreadyResolved, ErrAlertAlreadyResolved) {
		t.Fatal("sentinel mismatch")
	}
}
