package auth

import (
	"context"
	"sync"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

// browserDiagnostics is a test-only assignment store for the browser suite.
// It keeps the state rules the console depends on: idempotent requests by
// assignment ID, cancel before and during delivery, refusal after finishing,
// and device outcomes driven by test controls. The PostgreSQL store is
// covered by internal/controller's console diagnostics test.
type browserDiagnostics struct {
	mu      sync.Mutex
	now     func() time.Time
	records []workflows.AssignmentRecord
}

func (d *browserDiagnostics) DeviceDiagnostics(_ context.Context, deviceID, after string, _ int) (workflows.AssignmentListPage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if deviceID != "endpoint:browser-a" && deviceID != "endpoint:browser-b" && deviceID != "endpoint:browser-fixture" {
		return workflows.AssignmentListPage{}, webconsole.ErrDeviceNotFound
	}
	if after != "" {
		return workflows.AssignmentListPage{}, webconsole.ErrDeviceQueryInvalid
	}
	page := workflows.AssignmentListPage{DeviceID: deviceID, Assignments: []workflows.AssignmentRecord{}}
	for _, record := range d.records {
		if record.DeviceID == deviceID {
			page.Assignments = append(page.Assignments, record)
		}
	}
	return page, nil
}

func (d *browserDiagnostics) RequestDiagnostic(_ context.Context, request workflows.AssignmentRequest, by workflows.Actor) (workflows.AssignmentRecord, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, record := range d.records {
		if record.AssignmentID == request.AssignmentID {
			if record.DeviceID != request.DeviceID || record.ProbeID != request.ProbeID {
				return workflows.AssignmentRecord{}, false, workflows.ErrAssignmentConflict
			}
			return record, false, nil
		}
	}
	now := d.now().UTC().Truncate(time.Second)
	record := workflows.AssignmentRecord{AssignmentID: request.AssignmentID, DeviceID: request.DeviceID, ProbeID: request.ProbeID,
		Status: workflows.StatusPending, IssuedAt: now, ExpiresAt: now.Add(time.Duration(request.ExpiresInSeconds) * time.Second),
		RequestedBy: by, SignedAssignment: contracts.DiagnosticAssignmentV1{Arguments: request.Arguments, Budget: request.Budget},
		Events: []workflows.AssignmentEvent{{ToStatus: string(workflows.StatusPending), Reason: "created", At: now, By: &by}}}
	d.records = append(d.records, record)
	return record, true, nil
}

func (d *browserDiagnostics) CancelDiagnostic(_ context.Context, deviceID, assignmentID string, by workflows.Actor) (workflows.AssignmentRecord, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, record := range d.records {
		if record.AssignmentID != assignmentID || record.DeviceID != deviceID {
			continue
		}
		next := record.Status
		switch record.Status {
		case workflows.StatusPending:
			next = workflows.StatusCancelled
		case workflows.StatusLeased:
			next = workflows.StatusCancelRequested
		case workflows.StatusCancelled, workflows.StatusCancelRequested:
			return record, nil
		default:
			return record, workflows.ErrAssignmentTerminal
		}
		d.transition(i, next, "cancel_requested", &by)
		d.records[i].CancelRequested = true
		return d.records[i], nil
	}
	return workflows.AssignmentRecord{}, workflows.ErrAssignmentNotFound
}

func (d *browserDiagnostics) transition(i int, to workflows.AssignmentStatus, reason string, by *workflows.Actor) {
	now := d.now().UTC().Truncate(time.Second)
	from := d.records[i].Status
	d.records[i].Status = to
	d.records[i].Events = append(d.records[i].Events, workflows.AssignmentEvent{FromStatus: string(from), ToStatus: string(to), Reason: reason, At: now, By: by})
	if to.IsTerminal() {
		d.records[i].TerminalAt = &now
		d.records[i].TerminalReason = &reason
	}
}

// device applies one device outcome to the newest open assignment.
func (d *browserDiagnostics) device(outcome string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := len(d.records) - 1; i >= 0; i-- {
		r := &d.records[i]
		if r.Status.IsTerminal() {
			continue
		}
		now := d.now().UTC().Truncate(time.Second)
		switch outcome {
		case "lease":
			r.DeliveryCount++
			r.LastDispatchedAt = &now
			d.transition(i, workflows.StatusLeased, "dispatched", nil)
		case "fail", "late":
			state, reason := workflows.StatusFailed, "probe_error"
			accepted := now
			if outcome == "late" {
				state, reason = workflows.StatusSucceeded, "completed"
				accepted = r.ExpiresAt.Add(10 * time.Minute)
			}
			var resultReason *string
			if state == workflows.StatusFailed {
				resultReason = &reason
			}
			r.Result = &contracts.DiagnosticResultV1{State: string(state), Reason: resultReason, FinishedAt: now.Format(time.RFC3339),
				Evidence: []contracts.DiagnosticEvidenceV1{{ReferenceID: "ref:browser:" + outcome, SHA256: "ab" + "cd" + "ef" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789", SizeBytes: 64}}}
			r.ResultAcceptedAt = &accepted
			d.transition(i, state, reason, nil)
		}
		return
	}
}
