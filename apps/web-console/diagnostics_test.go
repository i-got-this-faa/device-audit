package webconsole

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

type fakeDiagnostics struct {
	page  workflows.AssignmentListPage
	err   error
	after string
}

func (f *fakeDiagnostics) DeviceDiagnostics(_ context.Context, _ string, after string, _ int) (workflows.AssignmentListPage, error) {
	f.after = after
	return f.page, f.err
}

func (f *fakeDiagnostics) RequestDiagnostic(context.Context, workflows.AssignmentRequest, workflows.Actor) (workflows.AssignmentRecord, bool, error) {
	return workflows.AssignmentRecord{}, false, errors.New("not used")
}

func (f *fakeDiagnostics) CancelDiagnostic(context.Context, string, string, workflows.Actor) (workflows.AssignmentRecord, error) {
	return workflows.AssignmentRecord{}, errors.New("not used")
}

var diagIssued = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

func assignment(id string, status workflows.AssignmentStatus) workflows.AssignmentRecord {
	component := "storage:disk-0"
	return workflows.AssignmentRecord{AssignmentID: id, DeviceID: "device:a", ProbeID: contracts.DiagnosticProbeStorageHealthV1, Status: status,
		IssuedAt: diagIssued, ExpiresAt: diagIssued.Add(time.Hour), RequestedBy: workflows.Actor{Subject: "admin:a"},
		SignedAssignment: contracts.DiagnosticAssignmentV1{Arguments: contracts.DiagnosticArgumentsV1{ComponentID: &component}},
		Events:           []workflows.AssignmentEvent{{ToStatus: "pending", Reason: "created", At: diagIssued, By: &workflows.Actor{Subject: "admin:a"}}}}
}

func withResult(r workflows.AssignmentRecord, state string, reason *string, accepted time.Time) workflows.AssignmentRecord {
	r.Result = &contracts.DiagnosticResultV1{State: state, Reason: reason, FinishedAt: utc(diagIssued.Add(time.Minute)),
		Evidence: []contracts.DiagnosticEvidenceV1{{ReferenceID: "ref:" + r.AssignmentID, SHA256: strings.Repeat("ab", 32), SizeBytes: 42}}}
	r.ResultAcceptedAt = &accepted
	terminal := accepted
	r.TerminalAt = &terminal
	return r
}

func renderDiagnostics(t *testing.T, view *DiagnosticsView, status int) string {
	t.Helper()
	w := httptest.NewRecorder()
	if err := WritePage(w, status, Page{Title: "Device diagnostics", Section: "devices", Subject: "viewer", Diagnostics: view}); err != nil {
		t.Fatal(err)
	}
	return w.Body.String()
}

func TestDiagnosticsPageShowsDurableStatusAndOnlyOffersAdminActions(t *testing.T) {
	probeError := "probe_error"
	next := "123.4"
	store := &fakeDiagnostics{page: workflows.AssignmentListPage{NextAfter: &next, Assignments: []workflows.AssignmentRecord{
		assignment("console:pending", workflows.StatusPending),
		assignment("console:leased", workflows.StatusLeased),
		assignment("console:cancel", workflows.StatusCancelRequested),
		assignment("console:expired", workflows.StatusExpired),
		withResult(assignment("console:failed", workflows.StatusFailed), "failed", &probeError, diagIssued.Add(2*time.Minute)),
		withResult(assignment("console:late", workflows.StatusSucceeded), "succeeded", nil, diagIssued.Add(2*time.Hour)),
	}}}
	view, status, err := DeviceDiagnostics(context.Background(), store, url.Values{}, "device:a", true, "csrf-token")
	if err != nil || status != http.StatusOK || view.State != "ready" || len(view.Rows) != 6 || !strings.HasPrefix(view.NewAssignmentID, "console:") {
		t.Fatalf("view=%+v status=%d err=%v", view, status, err)
	}
	cancellable := map[string]bool{}
	for _, row := range view.Rows {
		cancellable[row.ID] = row.Cancellable
	}
	if !cancellable["console:pending"] || !cancellable["console:leased"] || cancellable["console:cancel"] || cancellable["console:expired"] || cancellable["console:failed"] {
		t.Fatalf("cancel offered on the wrong rows: %v", cancellable)
	}
	if !view.Rows[5].ReportedLate || view.Rows[4].ReportedLate {
		t.Fatalf("late report flag wrong: %+v", view.Rows)
	}
	body := renderDiagnostics(t, view, status)
	for _, want := range []string{`"CanRequest":true`, `"CSRFToken":"csrf-token"`, "Waiting for device", "Running on device", "Cancellation requested",
		`"Status":"expired"`, `"Status":"failed"`, `"ResultReason":"probe_error"`, `"ReportedLate":true`, "ref:console:late",
		"/console/devices/device:a/diagnostics/console:pending/cancel", `"NextURL":`, "Storage health", "Recent system errors"} {
		if !strings.Contains(body, want) {
			t.Fatalf("page lacks %q: %s", want, body)
		}
	}
	// A viewer sees the same status but no form, token or cancel action.
	view, _, _ = DeviceDiagnostics(context.Background(), store, url.Values{}, "device:a", false, "csrf-token")
	body = renderDiagnostics(t, view, http.StatusOK)
	if strings.Contains(body, `"CanRequest":true`) || strings.Contains(body, "csrf-token") || strings.Contains(body, `"Cancellable":true`) || !strings.Contains(body, "Waiting for device") {
		t.Fatalf("viewer page offers actions: %s", body)
	}
}

func TestDiagnosticsPageFailureStates(t *testing.T) {
	cases := []struct {
		name   string
		store  DiagnosticConsole
		query  url.Values
		state  string
		status int
	}{
		{"not configured", nil, url.Values{}, "not-configured", http.StatusOK},
		{"empty", &fakeDiagnostics{}, url.Values{}, "empty", http.StatusOK},
		{"unknown device", &fakeDiagnostics{err: ErrDeviceNotFound}, url.Values{}, "not-found", http.StatusNotFound},
		{"bad cursor", &fakeDiagnostics{err: ErrDeviceQueryInvalid}, url.Values{"after": {"x"}}, "invalid", http.StatusBadRequest},
		{"store down", &fakeDiagnostics{err: errors.New("down")}, url.Values{}, "error", http.StatusServiceUnavailable},
		{"unknown parameter", &fakeDiagnostics{}, url.Values{"probe": {"x"}}, "invalid", http.StatusBadRequest},
		{"unknown notice", &fakeDiagnostics{}, url.Values{"notice": {"<script>"}}, "invalid", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			view, status, _ := DeviceDiagnostics(context.Background(), tc.store, tc.query, "device:a", true, "csrf")
			if view.State != tc.state || status != tc.status {
				t.Fatalf("state=%s status=%d", view.State, status)
			}
			body := renderDiagnostics(t, view, status)
			if tc.state != "empty" && strings.Contains(body, `"CanRequest":true`) {
				t.Fatalf("%s page offers a request form", tc.state)
			}
		})
	}
	view, _, _ := DeviceDiagnostics(context.Background(), &fakeDiagnostics{}, url.Values{"notice": {"already-requested"}}, "device:a", true, "csrf")
	if !strings.Contains(renderDiagnostics(t, view, http.StatusOK), "No second diagnostic was queued") {
		t.Fatal("duplicate submission notice missing")
	}
}

func TestParseDiagnosticFormAllowsOnlyOfferedBoundedProbes(t *testing.T) {
	storage := url.Values{"_csrf": {"t"}, "assignment_id": {"console:abc"}, "probe_id": {contracts.DiagnosticProbeStorageHealthV1}, "component_id": {"storage:disk-0"}}
	request, err := ParseDiagnosticForm(storage, "device:a")
	if err != nil || request.DeviceID != "device:a" || *request.Arguments.ComponentID != "storage:disk-0" || request.Budget.WallSeconds != 30 ||
		request.ExpiresInSeconds != 3600 || request.Arguments.LookbackSeconds != nil {
		t.Fatalf("storage request: %+v %v", request, err)
	}
	errorsForm := url.Values{"assignment_id": {"console:abc"}, "probe_id": {contracts.DiagnosticProbeSystemErrorsV1}, "lookback_seconds": {"86400"}, "max_entries": {"256"},
		"component_id": {"storage:disk-0"}}
	request, err = ParseDiagnosticForm(errorsForm, "device:a")
	if err != nil || *request.Arguments.LookbackSeconds != 86400 || *request.Arguments.MaxEntries != 256 || request.Arguments.ComponentID != nil || request.Budget.MaxOutputBytes != 262144 {
		t.Fatalf("system errors request: %+v %v", request, err)
	}
	for name, edit := range map[string]func(url.Values){
		"shell probe":       func(v url.Values) { v.Set("probe_id", "powershell") },
		"extra field":       func(v url.Values) { v.Set("wall_seconds", "300") },
		"repeated field":    func(v url.Values) { v.Add("probe_id", contracts.DiagnosticProbeStorageHealthV1) },
		"injected argument": func(v url.Values) { v.Set("component_id", "disk0 && format c:") },
		"missing component": func(v url.Values) { v.Del("component_id") },
		"non-console ID":    func(v url.Values) { v.Set("assignment_id", "assign:1") },
		"unoffered window": func(v url.Values) {
			v.Set("probe_id", contracts.DiagnosticProbeSystemErrorsV1)
			v.Set("lookback_seconds", "86401")
			v.Set("max_entries", "64")
		},
	} {
		form := url.Values{}
		for k, v := range storage {
			form[k] = append([]string{}, v...)
		}
		edit(form)
		if _, err := ParseDiagnosticForm(form, "device:a"); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// An ID the endpoint probe would refuse is caught here, with a message
	// that says what to type instead of a later component_not_found.
	for _, id := range []string{"disk:0", "storage:disk-64", "storage:disk-100", "storage:disk-01"} {
		form := url.Values{"assignment_id": {"console:abc"}, "probe_id": {contracts.DiagnosticProbeStorageHealthV1}, "component_id": {id}}
		_, err := ParseDiagnosticForm(form, "device:a")
		if !errors.Is(err, ErrDiagnosticDiskInvalid) {
			t.Fatalf("%s: err = %v, want ErrDiagnosticDiskInvalid", id, err)
		}
		if status, text := diagnosticActionStatus(err); status != http.StatusBadRequest || !strings.Contains(text, "storage:disk-0") {
			t.Fatalf("%s: status=%d text=%q", id, status, text)
		}
	}
}

func TestDiagnosticActionFailureMapsRefusals(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		text   string
	}{
		{workflows.ErrAssignmentTerminal, http.StatusConflict, "already finished"},
		{workflows.ErrAssignmentExpired, http.StatusConflict, "expired"},
		{workflows.ErrAssignmentDeviceRevoked, http.StatusConflict, "revoked"},
		{workflows.ErrAssignmentConflict, http.StatusConflict, "conflicts"},
		{workflows.ErrAssignmentNotFound, http.StatusNotFound, "not found"},
		{contracts.ErrDiagnosticProbeNotAllowlisted, http.StatusBadRequest, "allowlist"},
		{workflows.ErrAssignmentInvalid, http.StatusBadRequest, "not valid"},
		{errors.New("down"), http.StatusServiceUnavailable, "could not be reached"},
	} {
		view, status, _ := DiagnosticActionFailure(context.Background(), &fakeDiagnostics{}, "device:a", true, "csrf", tc.err)
		if status != tc.status || view.NoticeKind != "error" || !strings.Contains(view.Notice, tc.text) {
			t.Fatalf("%v: status=%d notice=%q", tc.err, status, view.Notice)
		}
	}
	if !IsDeviceDiagnosticsPath("/console/devices/device:a/diagnostics") || IsDeviceDiagnosticsPath("/console/devices/device:a/diagnostics/x") {
		t.Fatal("diagnostics path allowlist")
	}
}
