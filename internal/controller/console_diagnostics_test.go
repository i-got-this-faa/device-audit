package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

// TestConsoleDiagnosticsRequestCancelAndFollowDurableStatus drives the
// console's server-rendered diagnostics forms against the real repository,
// signer and session middleware.
func TestConsoleDiagnosticsRequestCancelAndFollowDurableStatus(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	diagKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, ed25519.SeedSize))
	diagPub := diagKey.Public().(ed25519.PublicKey)
	dev := enrollMeshTestDevice(t, b, "device:console-diag")
	other := enrollMeshTestDevice(t, b, "device:console-other")

	service, err := NewDiagnosticService(b.repo, b.admin, diagKey)
	if err != nil {
		t.Fatal(err)
	}
	b.admin.UseDiagnostics(service.Console())
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, Diagnostics: service}).Handler()
	admin, csrf := b.addSession(t, "admin:console-diag", auth.RoleAdmin, 0)
	viewer, viewerCSRF := b.addSession(t, "viewer:console-diag", auth.RoleViewer, 0)
	stale, staleCSRF := b.addSession(t, "admin:console-stale", auth.RoleAdmin, 5*time.Minute+time.Second)

	// The form action stays on the controller origin; the view is JSON for the UI.
	page := "/console/devices/" + dev.id + "/diagnostics"
	view := "/console/api/views/devices/" + dev.id + "/diagnostics"
	get := func(target, cookie string, want int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.Header.Set("Accept", "application/json")
		r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("GET %s: %d want %d: %s", target, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	post := func(target string, form url.Values, cookie, token string, want int) *httptest.ResponseRecorder {
		t.Helper()
		if token != "" {
			form.Set("_csrf", token)
		}
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://console.example.test")
		r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("POST %s: %d want %d: %s", target, w.Code, want, w.Body.String())
		}
		return w
	}
	formID := regexp.MustCompile(`"NewAssignmentID":"([^"]+)"`)
	// diagRows reads the JSON read model the UI renders; the HTML that used to
	// carry these rows now lives in the Next.js app, so the controller contract
	// is what this database test holds.
	diagRows := func(cookie string) map[string]webconsole.DiagnosticRow {
		t.Helper()
		var decoded webconsole.Page
		body := get(view, cookie, http.StatusOK)
		if err := json.Unmarshal([]byte(body), &decoded); err != nil || decoded.Diagnostics == nil {
			t.Fatalf("diagnostics view did not decode: %s", body)
		}
		rows := map[string]webconsole.DiagnosticRow{}
		for _, row := range decoded.Diagnostics.Rows {
			rows[row.ID] = row
		}
		return rows
	}
	storage := func(id string) url.Values {
		return url.Values{"assignment_id": {id}, "probe_id": {contracts.DiagnosticProbeStorageHealthV1}, "component_id": {"storage:disk-0"}}
	}
	assignments := func(device string) []workflows.AssignmentRecord {
		t.Helper()
		listed, err := b.repo.ListDeviceDiagnosticAssignments(ctx, device, 50, "")
		if err != nil {
			t.Fatal(err)
		}
		return listed.Assignments
	}

	// A viewer reads the page but is offered no form and cannot act.
	body := get(view, viewer, http.StatusOK)
	if strings.Contains(body, `"CanRequest":true`) || !strings.Contains(body, `"State":"empty"`) {
		t.Fatalf("viewer page offered actions or misreported state: %s", body)
	}
	post(page, storage("console:viewer"), viewer, viewerCSRF, http.StatusForbidden)
	post(page, storage("console:stale"), stale, staleCSRF, http.StatusForbidden)
	post(page, storage("console:nocsrf"), admin, "", http.StatusForbidden)
	if len(assignments(dev.id)) != 0 {
		t.Fatal("a denied action created an assignment")
	}

	// Denied input: nothing outside the allowlist or its offered options is signed.
	for name, form := range map[string]url.Values{
		"unlisted probe":   {"assignment_id": {"console:shell"}, "probe_id": {"arbitrary_shell.v1"}, "command": {"whoami"}},
		"unknown field":    {"assignment_id": {"console:extra"}, "probe_id": {contracts.DiagnosticProbeStorageHealthV1}, "component_id": {"storage:disk-0"}, "budget": {"300"}},
		"unoffered window": {"assignment_id": {"console:window"}, "probe_id": {contracts.DiagnosticProbeSystemErrorsV1}, "lookback_seconds": {"7"}, "max_entries": {"64"}},
		"component shell":  {"assignment_id": {"console:inject"}, "probe_id": {contracts.DiagnosticProbeStorageHealthV1}, "component_id": {"disk0; rm -rf /"}},
		"foreign ID":       {"assignment_id": {"assign:not-console"}, "probe_id": {contracts.DiagnosticProbeStorageHealthV1}, "component_id": {"storage:disk-0"}},
	} {
		w := post(page, form, admin, csrf, http.StatusBadRequest)
		if !strings.Contains(w.Body.String(), `"NoticeKind":"error"`) {
			t.Fatalf("%s: no error notice: %s", name, w.Body.String())
		}
	}
	post("/console/devices/device:missing/diagnostics", storage("console:missing"), admin, csrf, http.StatusNotFound)
	if len(assignments(dev.id)) != 0 {
		t.Fatal("refused input created an assignment")
	}

	// Request from the form's own ID; a duplicate submission queues nothing new.
	body = get(view, admin, http.StatusOK)
	match := formID.FindStringSubmatch(body)
	if match == nil || !strings.Contains(body, `"CanRequest":true`) {
		t.Fatalf("admin page offers no request form: %s", body)
	}
	first := match[1]
	w := post(page, storage(first), admin, csrf, http.StatusSeeOther)
	if w.Header().Get("Location") != page+"?notice=requested" {
		t.Fatalf("request redirect: %s", w.Header().Get("Location"))
	}
	w = post(page, storage(first), admin, csrf, http.StatusSeeOther)
	if w.Header().Get("Location") != page+"?notice=already-requested" || len(assignments(dev.id)) != 1 {
		t.Fatalf("duplicate submission: %s, %d assignments", w.Header().Get("Location"), len(assignments(dev.id)))
	}
	changed := storage(first)
	changed.Set("component_id", "storage:disk-1")
	post(page, changed, admin, csrf, http.StatusConflict)
	recorded := assignments(dev.id)[0]
	if recorded.SignedAssignment.VerifySignature(diagPub) != nil || recorded.RequestedBy.Subject != "admin:console-diag" ||
		recorded.SignedAssignment.Budget != (contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 65536}) {
		t.Fatalf("console request not signed with fixed bounds: %+v", recorded)
	}
	body = get(view+"?notice=requested", admin, http.StatusOK)
	if !strings.Contains(body, "Diagnostic requested") || !strings.Contains(body, `"Status":"pending"`) || !strings.Contains(body, `"Cancellable":true`) {
		t.Fatalf("pending assignment not shown: %s", body)
	}

	// Cancel before delivery: terminal at once, and never dispatched.
	cancel := page + "/" + first + "/cancel"
	post("/console/devices/"+other.id+"/diagnostics/"+first+"/cancel", url.Values{}, admin, csrf, http.StatusNotFound)
	post(cancel, url.Values{}, viewer, viewerCSRF, http.StatusForbidden)
	w = post(cancel, url.Values{}, admin, csrf, http.StatusSeeOther)
	if w.Header().Get("Location") != page+"?notice=cancelled" {
		t.Fatalf("cancel redirect: %s", w.Header().Get("Location"))
	}
	if poll, err := b.repo.PollDiagnosticAssignments(ctx, dev.id, time.Minute); err != nil || len(poll.Assignments) != 0 {
		t.Fatalf("cancelled assignment dispatched: %+v %v", poll, err)
	}
	// A repeated cancel is idempotent and changes nothing.
	if w := post(cancel, url.Values{}, admin, csrf, http.StatusSeeOther); w.Header().Get("Location") != page+"?notice=cancelled" {
		t.Fatalf("repeated cancel: %s", w.Header().Get("Location"))
	}
	body = get(view, admin, http.StatusOK)
	if !strings.Contains(body, `"Status":"cancelled"`) {
		t.Fatalf("cancelled status not shown: %s", body)
	}

	request := func(id string, form url.Values) workflows.AssignmentRecord {
		t.Helper()
		post(page, form, admin, csrf, http.StatusSeeOther)
		record, err := b.repo.DiagnosticAssignment(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	poll := func() contracts.DiagnosticAssignmentV1 {
		t.Helper()
		leased, err := b.repo.PollDiagnosticAssignments(ctx, dev.id, time.Minute)
		if err != nil || len(leased.Assignments) != 1 {
			t.Fatalf("poll: %+v %v", leased, err)
		}
		return leased.Assignments[0]
	}
	sequence := uint64(10)
	run := func(a contracts.DiagnosticAssignmentV1, probe func(context.Context, workflows.Request) ([]byte, error), at func() time.Time) contracts.DiagnosticResultV1 {
		t.Helper()
		sequence++
		result, err := workflows.ExecuteAssignedToResult(ctx, workflows.NewProbeRunner(probe), a, diagPub, dev.signing,
			b.repo.deploymentID, dev.id, "boot:console:1", "ref:console:"+a.AssignmentID[len("console:"):], sequence, at)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	ok := func(context.Context, workflows.Request) ([]byte, error) {
		return []byte(`{"schema_version":"device-audit.probe-evidence.v1","health":"ok"}`), nil
	}

	// Cancel while running: the device is told at its next poll.
	running := request("console:running", storage("console:running"))
	if poll().AssignmentID != running.AssignmentID {
		t.Fatal("wrong assignment leased")
	}
	w = post(page+"/console:running/cancel", url.Values{}, admin, csrf, http.StatusSeeOther)
	if w.Header().Get("Location") != page+"?notice=cancel-requested" {
		t.Fatalf("running cancel redirect: %s", w.Header().Get("Location"))
	}
	if next, err := b.repo.PollDiagnosticAssignments(ctx, dev.id, time.Minute); err != nil || len(next.CancelAssignmentIDs) != 1 {
		t.Fatalf("cancellation not delivered: %+v %v", next, err)
	}
	body = get(view+"?notice=cancel-requested", admin, http.StatusOK)
	if !strings.Contains(body, `"Status":"cancel_requested"`) || !strings.Contains(body, "Cancellation requested") {
		t.Fatalf("cancel_requested not shown: %s", body)
	}
	// The device finishes anyway with a signed result; it is kept and shown.
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, run(running.SignedAssignment, ok, b.clock.Now)); err != nil {
		t.Fatal(err)
	}

	// Failed probe: shown as a probe failure, never as a device finding.
	errorsForm := url.Values{"assignment_id": {"console:failing"}, "probe_id": {contracts.DiagnosticProbeSystemErrorsV1}, "lookback_seconds": {"3600"}, "max_entries": {"64"}}
	failing := request("console:failing", errorsForm)
	poll()
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, run(failing.SignedAssignment, func(context.Context, workflows.Request) ([]byte, error) {
		return nil, errors.New("event log unavailable")
	}, b.clock.Now)); err != nil {
		t.Fatal(err)
	}
	if failed := diagRows(admin)["console:failing"]; failed.Status != "failed" || failed.ResultReason != "probe_error" {
		t.Fatalf("failed probe not shown as a probe failure: %+v", failed)
	}
	// Finished work cannot be cancelled, and the page says so instead of reporting success.
	if w := post(page+"/console:failing/cancel", url.Values{}, admin, csrf, http.StatusConflict); !strings.Contains(w.Body.String(), "already finished") {
		t.Fatalf("terminal cancel notice: %s", w.Body.String())
	}

	// Offline completion: finished before the deadline, reported after it.
	offline := request("console:offline", storage("console:offline"))
	poll()
	finishedAt := b.clock.Now()
	result := run(offline.SignedAssignment, ok, func() time.Time { return finishedAt })
	b.clock.Advance(offline.ExpiresAt.Sub(b.clock.Now()) + time.Minute)
	admin, csrf = b.addSession(t, "admin:console-diag", auth.RoleAdmin, 0) // sessions idle out as the clock moves
	if _, _, err := b.repo.SubmitDiagnosticResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	offlineRow := diagRows(admin)["console:offline"]
	if offlineRow.Status != "succeeded" || !offlineRow.ReportedLate || len(offlineRow.Evidence) == 0 || offlineRow.Evidence[0].ReferenceID != "ref:console:offline" {
		t.Fatalf("offline completion not shown: %+v", offlineRow)
	}

	// Expired: never delivered before its deadline; cancel is refused and no cancel form is offered.
	expiring := request("console:expiring", storage("console:expiring"))
	b.clock.Advance(expiring.ExpiresAt.Sub(b.clock.Now()) + time.Second)
	admin, csrf = b.addSession(t, "admin:console-diag", auth.RoleAdmin, 0) // sessions idle out as the clock moves
	expiredRow := diagRows(admin)["console:expiring"]
	if expiredRow.Status != "expired" || expiredRow.Cancellable || expiredRow.CancelURL != "" {
		t.Fatalf("expired assignment not shown or still cancellable: %+v", expiredRow)
	}
	post(page+"/console:expiring/cancel", url.Values{}, admin, csrf, http.StatusConflict)

	// Revoked devices cannot receive new work.
	if _, _, err := b.repo.RevokeDevice(ctx, revocationRequest(other.id, "reason:retired"), "https://id.example.test", "admin:console-diag"); err != nil {
		t.Fatal(err)
	}
	post("/console/devices/"+other.id+"/diagnostics", storage("console:revoked"), admin, csrf, http.StatusConflict)
}
