package webconsole

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

// DiagnosticConsole is the durable diagnostic assignment store as the console
// uses it. The controller implementation signs with its diagnostic key and
// calls the same repository operations as the diagnostics JSON API.
type DiagnosticConsole interface {
	// DeviceDiagnostics pages one device's assignments, oldest first. An
	// unknown device returns ErrDeviceNotFound; a bad cursor ErrDeviceQueryInvalid.
	DeviceDiagnostics(ctx context.Context, deviceID, after string, limit int) (workflows.AssignmentListPage, error)
	// RequestDiagnostic signs and queues one allowlisted probe. A repeat of
	// the same request returns the stored record with created=false.
	RequestDiagnostic(ctx context.Context, request workflows.AssignmentRequest, by workflows.Actor) (workflows.AssignmentRecord, bool, error)
	// CancelDiagnostic cancels one of deviceID's assignments; another
	// device's assignment is reported as not found.
	CancelDiagnostic(ctx context.Context, deviceID, assignmentID string, by workflows.Actor) (workflows.AssignmentRecord, error)
}

// DiagnosticPageSize is the number of assignments shown per page.
const DiagnosticPageSize = 50

// DiagnosticAssignmentLifetime is how long a console request may wait for the device.
const DiagnosticAssignmentLifetime = time.Hour

// Console requests use only these allowlisted probes and fixed bounds. No
// form field is ever passed to a device as a command.
var consoleProbes = []DiagnosticProbeOption{
	{ID: contracts.DiagnosticProbeStorageHealthV1, Label: "Storage health", Description: "Reads one disk's health counters (read-only)."},
	{ID: contracts.DiagnosticProbeSystemErrorsV1, Label: "Recent system errors", Description: "Reads digests of recent system error events; log text is never returned."},
}

var consoleBudgets = map[string]contracts.DiagnosticBudgetV1{
	contracts.DiagnosticProbeStorageHealthV1: {WallSeconds: 30, MaxOutputBytes: 65536},
	contracts.DiagnosticProbeSystemErrorsV1:  {WallSeconds: 30, MaxOutputBytes: 262144},
}

// LookbackOptions and EntryOptions are the only system-error bounds offered.
var (
	LookbackOptions = []DiagnosticChoice{{"3600", "Last hour"}, {"21600", "Last 6 hours"}, {"86400", "Last 24 hours"}}
	EntryOptions    = []DiagnosticChoice{{"64", "64 events"}, {"256", "256 events"}}
)

type DiagnosticProbeOption struct {
	ID, Label, Description string
}

type DiagnosticChoice struct {
	Value, Label string
}

type DiagnosticEvidenceRow struct {
	ReferenceID, SHA256 string
	SizeBytes           uint32
}

type DiagnosticEventRow struct {
	At, From, To, Reason, By string
}

// DiagnosticRow is one assignment with its durable status and result.
type DiagnosticRow struct {
	ID, ProbeID, ProbeLabel, Arguments string
	Status, StatusLabel                string
	IssuedAt, ExpiresAt, RequestedBy   string
	DeliveryCount                      uint32
	LastDispatchedAt                   string
	CancelRequested, Cancellable       bool
	CancelURL                          string
	TerminalReason, TerminalAt         string
	HasResult                          bool
	ResultState, ResultReason          string
	ResultFinishedAt, ResultAcceptedAt string
	// ReportedLate: the device finished in time but its result arrived
	// after the assignment deadline, for example after it reconnected.
	ReportedLate bool
	Evidence     []DiagnosticEvidenceRow
	Events       []DiagnosticEventRow
}

// DiagnosticsView is the per-device diagnostics page. State is one of ready,
// empty, not-configured, not-found, invalid or error. Notice is set after an
// action; NoticeKind is success, info or error.
type DiagnosticsView struct {
	State, DeviceID, DeviceURL, ActionURL string
	CanRequest                            bool
	CSRFToken, NewAssignmentID            string
	Probes                                []DiagnosticProbeOption
	Lookbacks, Entries                    []DiagnosticChoice
	Notice, NoticeKind                    string
	Rows                                  []DiagnosticRow
	NextURL                               string
	Paged                                 bool
}

// IsDeviceDiagnosticsPath extends the login return allowlist to diagnostics pages.
func IsDeviceDiagnosticsPath(path string) bool {
	rest, ok := strings.CutPrefix(path, "/console/devices/")
	id, tail, found := strings.Cut(rest, "/")
	return ok && found && tail == "diagnostics" && deviceIDPattern.MatchString(id)
}

var diagnosticNotices = map[string]struct{ kind, text string }{
	"requested":         {"success", "Diagnostic requested. It runs when the device next polls; this page shows its durable status."},
	"already-requested": {"info", "This request was already submitted. No second diagnostic was queued."},
	"cancel-requested":  {"success", "Cancellation requested. The device was already running it and will stop at its next poll; the final status is shown when it reports."},
	"cancelled":         {"success", "Diagnostic cancelled before the device received it."},
}

// DeviceDiagnostics renders one page of a device's diagnostic assignments.
// admin controls whether request and cancel forms are offered; the server
// enforces the role on every action regardless.
func DeviceDiagnostics(ctx context.Context, store DiagnosticConsole, query url.Values, deviceID string, admin bool, csrf string) (*DiagnosticsView, int, error) {
	view := newDiagnosticsView(deviceID, admin, csrf)
	for key, values := range query {
		if (key != "after" && key != "notice") || len(values) != 1 || values[0] == "" {
			view.State = "invalid"
			view.withoutActions()
			return view, http.StatusBadRequest, nil
		}
	}
	if notice := query.Get("notice"); notice != "" {
		n, ok := diagnosticNotices[notice]
		if !ok {
			view.State = "invalid"
			view.withoutActions()
			return view, http.StatusBadRequest, nil
		}
		view.Notice, view.NoticeKind = n.text, n.kind
	}
	return loadDiagnostics(ctx, store, view, query.Get("after"), http.StatusOK)
}

func newDiagnosticsView(deviceID string, admin bool, csrf string) *DiagnosticsView {
	deviceURL := "/console/devices/" + url.PathEscape(deviceID)
	view := &DiagnosticsView{DeviceID: deviceID, DeviceURL: deviceURL, ActionURL: deviceURL + "/diagnostics",
		CanRequest: admin, Probes: consoleProbes, Lookbacks: LookbackOptions, Entries: EntryOptions}
	if admin {
		view.CSRFToken, view.NewAssignmentID = csrf, newConsoleAssignmentID()
	}
	return view
}

// withoutActions withdraws the request form: a page that cannot be read, or
// whose query was rejected, offers no actions regardless of role.
func (v *DiagnosticsView) withoutActions() {
	v.CanRequest = false
	v.CSRFToken, v.NewAssignmentID = "", ""
}

func loadDiagnostics(ctx context.Context, store DiagnosticConsole, view *DiagnosticsView, after string, status int) (*DiagnosticsView, int, error) {
	if store == nil {
		view.State, view.CanRequest = "not-configured", false
		return view, http.StatusOK, nil
	}
	page, err := store.DeviceDiagnostics(ctx, view.DeviceID, after, DiagnosticPageSize)
	if err != nil {
		view.Rows, view.NextURL, view.CanRequest = nil, "", false
		view.Notice, view.NoticeKind = "", ""
		switch {
		case errors.Is(err, ErrDeviceNotFound):
			view.State = "not-found"
			return view, http.StatusNotFound, nil
		case errors.Is(err, ErrDeviceQueryInvalid):
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
		view.State = "error"
		return view, http.StatusServiceUnavailable, err
	}
	for _, record := range page.Assignments {
		view.Rows = append(view.Rows, diagnosticRow(record, view))
	}
	view.State, view.Paged = "ready", after != ""
	if len(view.Rows) == 0 {
		view.State = "empty"
	}
	if page.NextAfter != nil {
		view.NextURL = view.ActionURL + "?" + url.Values{"after": {*page.NextAfter}}.Encode()
	}
	return view, status, nil
}

var diagnosticStatusLabels = map[workflows.AssignmentStatus]string{
	workflows.StatusPending: "Waiting for device", workflows.StatusLeased: "Running on device",
	workflows.StatusCancelRequested: "Cancellation requested", workflows.StatusSucceeded: "Succeeded",
	workflows.StatusFailed: "Probe failed", workflows.StatusCancelled: "Cancelled", workflows.StatusExpired: "Expired",
	workflows.StatusRebooted: "Interrupted by reboot", workflows.StatusRejected: "Rejected by device",
}

func probeLabel(id string) string {
	for _, probe := range consoleProbes {
		if probe.ID == id {
			return probe.Label
		}
	}
	return id
}

func diagnosticRow(r workflows.AssignmentRecord, view *DiagnosticsView) DiagnosticRow {
	row := DiagnosticRow{ID: r.AssignmentID, ProbeID: r.ProbeID, ProbeLabel: probeLabel(r.ProbeID), Status: string(r.Status),
		StatusLabel: diagnosticStatusLabels[r.Status], IssuedAt: utc(r.IssuedAt), ExpiresAt: utc(r.ExpiresAt),
		RequestedBy: r.RequestedBy.Subject, DeliveryCount: r.DeliveryCount, CancelRequested: r.CancelRequested}
	if row.StatusLabel == "" {
		row.StatusLabel = string(r.Status)
	}
	a := r.SignedAssignment.Arguments
	switch {
	case a.ComponentID != nil:
		row.Arguments = "Component " + *a.ComponentID
	case a.LookbackSeconds != nil && a.MaxEntries != nil:
		row.Arguments = "Last " + strconv.FormatUint(uint64(*a.LookbackSeconds), 10) + " seconds, at most " + strconv.FormatUint(uint64(*a.MaxEntries), 10) + " events"
	}
	if r.LastDispatchedAt != nil {
		row.LastDispatchedAt = utc(*r.LastDispatchedAt)
	}
	if r.TerminalReason != nil {
		row.TerminalReason = *r.TerminalReason
	}
	if r.TerminalAt != nil {
		row.TerminalAt = utc(*r.TerminalAt)
	}
	row.Cancellable = view.CanRequest && (r.Status == workflows.StatusPending || r.Status == workflows.StatusLeased)
	if row.Cancellable {
		row.CancelURL = view.ActionURL + "/" + url.PathEscape(r.AssignmentID) + "/cancel"
	}
	if res := r.Result; res != nil {
		row.HasResult, row.ResultState, row.ResultFinishedAt = true, res.State, res.FinishedAt
		if res.Reason != nil {
			row.ResultReason = *res.Reason
		}
		for _, e := range res.Evidence {
			row.Evidence = append(row.Evidence, DiagnosticEvidenceRow{ReferenceID: e.ReferenceID, SHA256: e.SHA256, SizeBytes: e.SizeBytes})
		}
		if r.ResultAcceptedAt != nil {
			row.ResultAcceptedAt = utc(*r.ResultAcceptedAt)
			row.ReportedLate = r.ResultAcceptedAt.After(r.ExpiresAt)
		}
	}
	for _, e := range r.Events {
		event := DiagnosticEventRow{At: utc(e.At), From: e.FromStatus, To: e.ToStatus, Reason: e.Reason}
		if e.By != nil {
			event.By = e.By.Subject
		}
		row.Events = append(row.Events, event)
	}
	return row
}

func newConsoleAssignmentID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "console:" + hex.EncodeToString(b[:])
}

// ErrDiagnosticDiskInvalid is a storage component ID the endpoint probe would
// refuse; it is caught here so the admin is not sent a component_not_found later.
var ErrDiagnosticDiskInvalid = fmt.Errorf("%w: storage component is not storage:disk-N", workflows.ErrAssignmentInvalid)

// ParseDiagnosticForm turns the request form into an allowlisted assignment.
// Only known fields with offered values are accepted; the budget and lifetime
// are fixed by the console, never taken from the browser.
func ParseDiagnosticForm(form url.Values, deviceID string) (workflows.AssignmentRequest, error) {
	invalid := fmt.Errorf("%w: console form outside the offered options", workflows.ErrAssignmentInvalid)
	allowed := map[string]bool{"_csrf": true, "assignment_id": true, "probe_id": true, "component_id": true, "lookback_seconds": true, "max_entries": true}
	for key, values := range form {
		if !allowed[key] || len(values) != 1 {
			return workflows.AssignmentRequest{}, invalid
		}
	}
	request := workflows.AssignmentRequest{AssignmentID: form.Get("assignment_id"), DeviceID: deviceID, ProbeID: form.Get("probe_id"),
		ExpiresInSeconds: uint32(DiagnosticAssignmentLifetime / time.Second)}
	if !deviceIDPattern.MatchString(request.AssignmentID) || !strings.HasPrefix(request.AssignmentID, "console:") {
		return workflows.AssignmentRequest{}, invalid
	}
	budget, ok := consoleBudgets[request.ProbeID]
	if !ok {
		return workflows.AssignmentRequest{}, contracts.ErrDiagnosticProbeNotAllowlisted
	}
	request.Budget = budget
	offered := func(value string, choices []DiagnosticChoice) (uint32, bool) {
		for _, choice := range choices {
			if choice.Value == value {
				n, _ := strconv.ParseUint(value, 10, 32)
				return uint32(n), true
			}
		}
		return 0, false
	}
	switch request.ProbeID {
	case contracts.DiagnosticProbeStorageHealthV1:
		component := strings.TrimSpace(form.Get("component_id"))
		if _, err := workflows.ParseStorageComponent(component); err != nil {
			return workflows.AssignmentRequest{}, ErrDiagnosticDiskInvalid
		}
		request.Arguments.ComponentID = &component
	case contracts.DiagnosticProbeSystemErrorsV1:
		lookback, okLookback := offered(form.Get("lookback_seconds"), LookbackOptions)
		entries, okEntries := offered(form.Get("max_entries"), EntryOptions)
		if !okLookback || !okEntries {
			return workflows.AssignmentRequest{}, invalid
		}
		request.Arguments.LookbackSeconds, request.Arguments.MaxEntries = &lookback, &entries
	}
	if err := request.Arguments.ValidateFor(request.ProbeID); err != nil {
		return workflows.AssignmentRequest{}, invalid
	}
	return request, nil
}

// DiagnosticActionFailure renders the page with an error notice for a
// refused request or cancellation, with the status code that describes it.
func DiagnosticActionFailure(ctx context.Context, store DiagnosticConsole, deviceID string, admin bool, csrf string, err error) (*DiagnosticsView, int, error) {
	view := newDiagnosticsView(deviceID, admin, csrf)
	status, text := diagnosticActionStatus(err)
	view.Notice, view.NoticeKind = text, "error"
	page, _, loadErr := loadDiagnostics(ctx, store, view, "", status)
	if page.State == "not-found" {
		return page, http.StatusNotFound, nil
	}
	if loadErr != nil {
		return page, http.StatusServiceUnavailable, loadErr
	}
	if status == http.StatusServiceUnavailable {
		return page, status, err
	}
	return page, status, nil
}

func diagnosticActionStatus(err error) (int, string) {
	switch {
	case errors.Is(err, contracts.ErrDiagnosticProbeNotAllowlisted):
		return http.StatusBadRequest, "That diagnostic is not on the allowlist. Only the listed read-only probes can be requested."
	case errors.Is(err, ErrDiagnosticDiskInvalid):
		return http.StatusBadRequest, "Enter the disk as storage:disk-N, for example storage:disk-0. N is the Windows disk number (0 to 63) shown in Disk Management."
	case errors.Is(err, workflows.ErrAssignmentInvalid), errors.Is(err, ErrDeviceQueryInvalid):
		return http.StatusBadRequest, "The request was not valid. Choose a listed probe and its offered options."
	case errors.Is(err, ErrDeviceNotFound), errors.Is(err, workflows.ErrAssignmentNotFound):
		return http.StatusNotFound, "That diagnostic was not found for this device."
	case errors.Is(err, workflows.ErrAssignmentDeviceRevoked):
		return http.StatusConflict, "This device is revoked, so no diagnostic can be requested."
	case errors.Is(err, workflows.ErrAssignmentTerminal):
		return http.StatusConflict, "This diagnostic has already finished, so it cannot be cancelled. Its final status is shown below."
	case errors.Is(err, workflows.ErrAssignmentExpired):
		return http.StatusConflict, "This diagnostic expired before it could be changed. Request a new one if it is still needed."
	case errors.Is(err, workflows.ErrAssignmentConflict):
		return http.StatusConflict, "This request conflicts with a diagnostic already recorded. Reload the page and try again."
	case errors.Is(err, workflows.ErrAssignmentUnauthorized):
		return http.StatusForbidden, "The controller refused to sign this diagnostic."
	}
	return http.StatusServiceUnavailable, "The diagnostic store could not be reached. Nothing was changed; try again."
}

// DiagnosticNotice is the redirect notice for a successful action.
func DiagnosticNotice(record workflows.AssignmentRecord, created bool, cancel bool) string {
	switch {
	case cancel && record.Status == workflows.StatusCancelRequested:
		return "cancel-requested"
	case cancel:
		return "cancelled"
	case !created:
		return "already-requested"
	}
	return "requested"
}
