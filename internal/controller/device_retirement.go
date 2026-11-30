package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/internal/revocationjournal"
)

// SEC11 #133: device retirement, removal and signing-key history.
//
// A device is active, revoked (SEC09), retired or removed. Retirement stops
// admission exactly as revocation does (device_enrollments.revoked_at, under
// the same row lock) and ends the key's history. Removal needs a retired or
// revoked device and schedules cleanup of its audit evidence. Nothing returns a
// device to an earlier state: the device ID and signing key stay reserved, and
// a repeat of the same action returns the original record. Raw audit evidence
// is only ever purged by the SEC10 retention schedule, never earlier, and
// manifests and their references are untouched.
//
// NET06 #130 adds later signing keys to this history. Retirement itself does
// not rotate a key; it ends the one that is still open.

const (
	DeviceLifecycleRequestVersion = "device-audit.device-lifecycle-request.v1"
	DeviceLifecycleEventVersion   = "device-audit.device-lifecycle-event.v1"
	DeviceLifecycleHistoryVersion = "device-audit.device-lifecycle-history.v1"

	DeviceActionRetire = "retire"
	DeviceActionRemove = "remove"

	DeviceStateActive  = "active"
	DeviceStateRevoked = "revoked"
	DeviceStateRetired = "retired"
	DeviceStateRemoved = "removed"
)

var (
	ErrDeviceLifecycleInvalid = errors.New("invalid device lifecycle request")
	// ErrDeviceLifecycleConflict reports an action the device's state does not allow.
	ErrDeviceLifecycleConflict = errors.New("device state does not allow this action")
	// ErrDeviceRetired reports a revocation attempt on a retired device, which has no revocation record.
	ErrDeviceRetired = errors.New("device is retired")

	lifecycleReasonPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// DeviceLifecycleRequestV1 is the body of a retire or remove request; the action comes from the route.
type DeviceLifecycleRequestV1 struct {
	SchemaVersion   string `json:"schema_version"`
	DeviceID        string `json:"device_id"`
	ReasonReference string `json:"reason_reference"`
}

func (r DeviceLifecycleRequestV1) validate() error {
	if r.SchemaVersion != DeviceLifecycleRequestVersion || !lifecycleReasonPattern.MatchString(r.DeviceID) || !lifecycleReasonPattern.MatchString(r.ReasonReference) {
		return ErrDeviceLifecycleInvalid
	}
	return nil
}

// DeviceEvidenceCleanupV1 says when a removed device's audit evidence will have been purged.
type DeviceEvidenceCleanupV1 struct {
	ScheduledAt   time.Time  `json:"scheduled_at"`
	CompleteAfter time.Time  `json:"complete_after"`
	CompletedAt   *time.Time `json:"completed_at"`
}

// DeviceLifecycleEventV1 is one durable retire or remove audit record.
type DeviceLifecycleEventV1 struct {
	SchemaVersion   string                   `json:"schema_version"`
	DeploymentID    string                   `json:"deployment_id"`
	DeviceID        string                   `json:"device_id"`
	Action          string                   `json:"action"`
	OccurredAt      time.Time                `json:"occurred_at"`
	ReasonReference string                   `json:"reason_reference"`
	SigningKeyID    string                   `json:"signing_key_id"`
	ActorIssuer     string                   `json:"actor_issuer"`
	ActorSubject    string                   `json:"actor_subject"`
	EvidenceCleanup *DeviceEvidenceCleanupV1 `json:"evidence_cleanup,omitempty"`
}

// DeviceKeyHistoryV1 is one signing key a device was enrolled with.
type DeviceKeyHistoryV1 struct {
	SigningKeyID string     `json:"signing_key_id"`
	ValidFrom    time.Time  `json:"valid_from"`
	EndedAt      *time.Time `json:"ended_at"`
	EndReason    string     `json:"end_reason,omitempty"`
	ActorIssuer  string     `json:"actor_issuer,omitempty"`
	ActorSubject string     `json:"actor_subject,omitempty"`
}

// DeviceNetworkKeyHistoryV1 is one X25519 key a device was admitted with.
type DeviceNetworkKeyHistoryV1 struct {
	NetworkPublicKey string     `json:"network_public_key"`
	ValidFrom        time.Time  `json:"valid_from"`
	EndedAt          *time.Time `json:"ended_at"`
	EndReason        string     `json:"end_reason,omitempty"`
}

// DeviceLifecycleHistoryV1 is a device's state, key history and lifecycle events.
type DeviceLifecycleHistoryV1 struct {
	SchemaVersion   string                      `json:"schema_version"`
	DeploymentID    string                      `json:"deployment_id"`
	DeviceID        string                      `json:"device_id"`
	State           string                      `json:"state"`
	Keys            []DeviceKeyHistoryV1        `json:"keys"`
	NetworkKeys     []DeviceNetworkKeyHistoryV1 `json:"network_keys"`
	Events          []DeviceLifecycleEventV1    `json:"events"`
	EvidenceCleanup *DeviceEvidenceCleanupV1    `json:"evidence_cleanup,omitempty"`
}

type lockedDevice struct {
	signingKeyID string
	revokedAt    *time.Time
}

func (s *PostgresRepository) lockDevice(ctx context.Context, tx *sql.Tx, deviceID string) (lockedDevice, error) {
	var d lockedDevice
	err := tx.QueryRowContext(ctx, `SELECT signing_key_id, revoked_at FROM device_enrollments
		WHERE deployment_id=$1 AND device_id=$2 FOR UPDATE`, s.deploymentID, deviceID).Scan(&d.signingKeyID, &d.revokedAt)
	if err != nil {
		return lockedDevice{}, repositoryReadError(err)
	}
	return d, nil
}

func (s *PostgresRepository) lifecycleEvent(ctx context.Context, q dbQueryer, deviceID, action string) (DeviceLifecycleEventV1, bool, error) {
	e := DeviceLifecycleEventV1{SchemaVersion: DeviceLifecycleEventVersion}
	err := q.QueryRowContext(ctx, `SELECT deployment_id, device_id, action, occurred_at, reason_reference, signing_key_id, actor_issuer, actor_subject
		FROM device_lifecycle_events WHERE deployment_id=$1 AND device_id=$2 AND action=$3`, s.deploymentID, deviceID, action).
		Scan(&e.DeploymentID, &e.DeviceID, &e.Action, &e.OccurredAt, &e.ReasonReference, &e.SigningKeyID, &e.ActorIssuer, &e.ActorSubject)
	if errors.Is(err, sql.ErrNoRows) {
		return e, false, nil
	}
	if err != nil {
		return e, false, repositoryReadError(err)
	}
	e.OccurredAt = e.OccurredAt.UTC()
	return e, true, nil
}

func (s *PostgresRepository) cleanupRecord(ctx context.Context, q dbQueryer, deviceID string) (*DeviceEvidenceCleanupV1, error) {
	c := DeviceEvidenceCleanupV1{}
	err := q.QueryRowContext(ctx, `SELECT scheduled_at, complete_after, completed_at FROM device_evidence_cleanup
		WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, deviceID).Scan(&c.ScheduledAt, &c.CompleteAfter, &c.CompletedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, repositoryReadError(err)
	}
	c.ScheduledAt, c.CompleteAfter = c.ScheduledAt.UTC(), c.CompleteAfter.UTC()
	if c.CompletedAt != nil {
		t := c.CompletedAt.UTC()
		c.CompletedAt = &t
	}
	return &c, nil
}

func (s *PostgresRepository) endKeyHistory(ctx context.Context, tx *sql.Tx, deviceID, keyID, reason string, at time.Time, issuer, subject string) error {
	// Only a still-open row is ended; an already ended key keeps its first reason.
	if _, err := tx.ExecContext(ctx, `UPDATE device_key_history SET ended_at=$4, end_reason=$5, actor_issuer=$6, actor_subject=$7
		WHERE deployment_id=$1 AND device_id=$2 AND signing_key_id=$3 AND ended_at IS NULL`,
		s.deploymentID, deviceID, keyID, at, reason, issuer, subject); err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

// RetireDevice stops admitting a device and ends its key history. created is
// false when the device was already retired; the original record is returned.
// A removed device conflicts. The actor must come from the authenticated session.
func (s *PostgresRepository) RetireDevice(ctx context.Context, request DeviceLifecycleRequestV1, issuer, subject string) (DeviceLifecycleEventV1, bool, error) {
	if err := request.validate(); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	defer tx.Rollback()
	device, err := s.lockDevice(ctx, tx, request.DeviceID)
	if err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	if existing, found, err := s.lifecycleEvent(ctx, tx, request.DeviceID, DeviceActionRetire); err != nil || found {
		return existing, false, err
	}
	if _, removed, err := s.lifecycleEvent(ctx, tx, request.DeviceID, DeviceActionRemove); err != nil || removed {
		if err == nil {
			err = ErrDeviceLifecycleConflict
		}
		return DeviceLifecycleEventV1{}, false, err
	}
	// Read the clock after locking so a sample that held the lock is ordered first.
	now := s.now().UTC().Truncate(time.Microsecond)
	if device.revokedAt == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE device_enrollments SET revoked_at=$3 WHERE deployment_id=$1 AND device_id=$2`,
			s.deploymentID, request.DeviceID, now); err != nil {
			return DeviceLifecycleEventV1{}, false, repositoryUnavailable(err)
		}
	}
	if err := s.endKeyHistory(ctx, tx, request.DeviceID, device.signingKeyID, "retired", now, issuer, subject); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	if err := endOpenNetworkKey(ctx, tx, s.deploymentID, request.DeviceID, "retired", now); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	event, err := s.insertLifecycleEvent(ctx, tx, request, DeviceActionRetire, device.signingKeyID, now, issuer, subject)
	if err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	if err := s.journalDevice(revocationjournal.KindDeviceRetired, request.DeviceID, request.ReasonReference, "", now, issuer, subject); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	if err := repositoryCommit(tx); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	s.admissionChanged()
	return event, true, nil
}

// RemoveDevice records the removal of a retired or revoked device and schedules
// cleanup of its audit evidence. created is false for a repeat.
func (s *PostgresRepository) RemoveDevice(ctx context.Context, request DeviceLifecycleRequestV1, issuer, subject string) (DeviceLifecycleEventV1, bool, error) {
	if err := request.validate(); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	defer tx.Rollback()
	device, err := s.lockDevice(ctx, tx, request.DeviceID)
	if err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	if existing, found, err := s.lifecycleEvent(ctx, tx, request.DeviceID, DeviceActionRemove); err != nil || found {
		if found {
			existing.EvidenceCleanup, err = s.cleanupRecord(ctx, tx, request.DeviceID)
		}
		return existing, false, err
	}
	if device.revokedAt == nil {
		return DeviceLifecycleEventV1{}, false, ErrDeviceLifecycleConflict
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if err := s.endKeyHistory(ctx, tx, request.DeviceID, device.signingKeyID, "removed", now, issuer, subject); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	if err := endOpenNetworkKey(ctx, tx, s.deploymentID, request.DeviceID, "removed", now); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	event, err := s.insertLifecycleEvent(ctx, tx, request, DeviceActionRemove, device.signingKeyID, now, issuer, subject)
	if err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	if err := s.journalDevice(revocationjournal.KindDeviceRemoved, request.DeviceID, request.ReasonReference, "", now, issuer, subject); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	// Scoped to this device: only its audit evidence counts toward the schedule.
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_evidence_cleanup (deployment_id, device_id, scheduled_at, complete_after)
		SELECT $1, $2, $3, GREATEST($3, COALESCE(MAX(retention_expires_at), $3))
		FROM audit_evidence WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, request.DeviceID, now); err != nil {
		return DeviceLifecycleEventV1{}, false, repositoryUnavailable(err)
	}
	if event.EvidenceCleanup, err = s.cleanupRecord(ctx, tx, request.DeviceID); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	if err := repositoryCommit(tx); err != nil {
		return DeviceLifecycleEventV1{}, false, err
	}
	s.admissionChanged()
	return event, true, nil
}

func (s *PostgresRepository) insertLifecycleEvent(ctx context.Context, tx *sql.Tx, request DeviceLifecycleRequestV1, action, keyID string, now time.Time, issuer, subject string) (DeviceLifecycleEventV1, error) {
	event := DeviceLifecycleEventV1{SchemaVersion: DeviceLifecycleEventVersion, DeploymentID: s.deploymentID, DeviceID: request.DeviceID,
		Action: action, OccurredAt: now, ReasonReference: request.ReasonReference, SigningKeyID: keyID, ActorIssuer: issuer, ActorSubject: subject}
	if issuer == "" || subject == "" {
		return DeviceLifecycleEventV1{}, ErrDeviceLifecycleInvalid
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_lifecycle_events (deployment_id, device_id, action, occurred_at, reason_reference, signing_key_id, actor_issuer, actor_subject)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, s.deploymentID, request.DeviceID, action, now, request.ReasonReference, keyID, issuer, subject); err != nil {
		return DeviceLifecycleEventV1{}, repositoryUnavailable(err)
	}
	return event, nil
}

// CompleteDeviceEvidenceCleanups marks a removed device's cleanup complete once
// its retention schedule has passed and none of its audit evidence bytes remain.
// It deletes nothing: purging is the SEC10 retention job's work. It returns how
// many cleanups it completed.
func (s *PostgresRepository) CompleteDeviceEvidenceCleanups(ctx context.Context) (int, error) {
	now := s.now().UTC().Truncate(time.Microsecond)
	result, err := s.db.ExecContext(ctx, `UPDATE device_evidence_cleanup c SET completed_at=$2
		WHERE c.deployment_id=$1 AND c.completed_at IS NULL AND c.complete_after <= $2
		  AND NOT EXISTS (SELECT 1 FROM audit_evidence e WHERE e.deployment_id=c.deployment_id AND e.device_id=c.device_id)`,
		s.deploymentID, now)
	if err != nil {
		return 0, repositoryUnavailable(err)
	}
	n, _ := result.RowsAffected()
	return int(n), nil
}

// DeviceLifecycleHistory returns the device's state, full key history and lifecycle events.
func (s *PostgresRepository) DeviceLifecycleHistory(ctx context.Context, deviceID string) (DeviceLifecycleHistoryV1, error) {
	history := DeviceLifecycleHistoryV1{SchemaVersion: DeviceLifecycleHistoryVersion, DeploymentID: s.deploymentID, DeviceID: deviceID,
		Keys: []DeviceKeyHistoryV1{}, NetworkKeys: []DeviceNetworkKeyHistoryV1{}, Events: []DeviceLifecycleEventV1{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return history, repositoryUnavailable(err)
	}
	defer tx.Rollback()
	var revokedAt *time.Time
	if err := tx.QueryRowContext(ctx, `SELECT revoked_at FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2`,
		s.deploymentID, deviceID).Scan(&revokedAt); err != nil {
		return history, repositoryReadError(err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT signing_key_id, valid_from, ended_at, COALESCE(end_reason,''), COALESCE(actor_issuer,''), COALESCE(actor_subject,'')
		FROM device_key_history WHERE deployment_id=$1 AND device_id=$2 ORDER BY valid_from, signing_key_id`, s.deploymentID, deviceID)
	if err != nil {
		return history, repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var k DeviceKeyHistoryV1
		if err := rows.Scan(&k.SigningKeyID, &k.ValidFrom, &k.EndedAt, &k.EndReason, &k.ActorIssuer, &k.ActorSubject); err != nil {
			return history, repositoryUnavailable(err)
		}
		k.ValidFrom = k.ValidFrom.UTC()
		if k.EndedAt != nil {
			t := k.EndedAt.UTC()
			k.EndedAt = &t
		}
		history.Keys = append(history.Keys, k)
	}
	if err := rows.Err(); err != nil {
		return history, repositoryUnavailable(err)
	}
	netRows, err := tx.QueryContext(ctx, `SELECT encode(network_public_key, 'hex'), valid_from, ended_at, COALESCE(end_reason, '')
		FROM device_network_key_history WHERE deployment_id=$1 AND device_id=$2 ORDER BY valid_from, network_public_key`, s.deploymentID, deviceID)
	if err != nil {
		return history, repositoryUnavailable(err)
	}
	defer netRows.Close()
	for netRows.Next() {
		var key DeviceNetworkKeyHistoryV1
		if err := netRows.Scan(&key.NetworkPublicKey, &key.ValidFrom, &key.EndedAt, &key.EndReason); err != nil {
			return history, repositoryUnavailable(err)
		}
		key.ValidFrom = key.ValidFrom.UTC()
		if key.EndedAt != nil {
			t := key.EndedAt.UTC()
			key.EndedAt = &t
		}
		history.NetworkKeys = append(history.NetworkKeys, key)
	}
	if err := netRows.Err(); err != nil {
		return history, repositoryUnavailable(err)
	}
	history.State = DeviceStateActive
	if revokedAt != nil {
		history.State = DeviceStateRevoked
	}
	for _, action := range []string{DeviceActionRetire, DeviceActionRemove} {
		event, found, err := s.lifecycleEvent(ctx, tx, deviceID, action)
		if err != nil {
			return history, err
		}
		if found {
			history.Events = append(history.Events, event)
			history.State = map[string]string{DeviceActionRetire: DeviceStateRetired, DeviceActionRemove: DeviceStateRemoved}[action]
		}
	}
	history.EvidenceCleanup, err = s.cleanupRecord(ctx, tx, deviceID)
	return history, err
}

func (s *RevocationService) registerLifecycle(mux *http.ServeMux) {
	mux.Handle("POST /console/api/devices/{id}/retirement", s.auth.RequireFreshAdmin(http.HandlerFunc(s.lifecycleAction(DeviceActionRetire))))
	mux.Handle("POST /console/api/devices/{id}/removal", s.auth.RequireFreshAdmin(http.HandlerFunc(s.lifecycleAction(DeviceActionRemove))))
	mux.Handle("GET /console/api/devices/{id}/lifecycle-history", s.auth.RequireRole(auth.RoleViewer, http.HandlerFunc(s.history)))
}

func (s *RevocationService) lifecycleAction(action string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if _, err := parseScopedQuery(r, s.repository.deploymentID, false); err != nil {
			if errors.Is(err, ErrDeviceStateScope) {
				http.Error(w, "selected deployment is not available", http.StatusForbidden)
				return
			}
			http.Error(w, "expected lifecycle JSON without query parameters", http.StatusBadRequest)
			return
		}
		contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || contentType != "application/json" {
			http.Error(w, "expected lifecycle JSON without query parameters", http.StatusBadRequest)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		defer r.Body.Close()
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var request DeviceLifecycleRequestV1
		if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF || request.DeviceID != r.PathValue("id") {
			http.Error(w, "invalid device lifecycle request", http.StatusBadRequest)
			return
		}
		issuer, subject, ok := auth.SessionIdentity(r.Context())
		if !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		do := s.repository.RetireDevice
		if action == DeviceActionRemove {
			do = s.repository.RemoveDevice
		}
		event, created, err := do(r.Context(), request, issuer, subject)
		switch {
		case err == nil && created:
			writeJSON(w, http.StatusCreated, event)
		case err == nil:
			writeJSON(w, http.StatusOK, event)
		case errors.Is(err, ErrRepositoryNotFound):
			http.Error(w, "enrolled device not found", http.StatusNotFound)
		case errors.Is(err, ErrDeviceLifecycleInvalid):
			http.Error(w, "invalid device lifecycle request", http.StatusBadRequest)
		case errors.Is(err, ErrDeviceLifecycleConflict):
			http.Error(w, "device state does not allow this action", http.StatusConflict)
		default:
			http.Error(w, "device lifecycle change unavailable; repeat the request to confirm the outcome", http.StatusServiceUnavailable)
		}
	}
}

func (s *RevocationService) history(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	if _, err := parseScopedQuery(r, s.repository.deploymentID, false); err != nil {
		if errors.Is(err, ErrDeviceStateScope) {
			http.Error(w, "selected deployment is not available", http.StatusForbidden)
			return
		}
		http.Error(w, "unexpected query parameters", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	if !lifecycleReasonPattern.MatchString(id) {
		http.Error(w, "enrolled device not found", http.StatusNotFound)
		return
	}
	history, err := s.repository.DeviceLifecycleHistory(r.Context(), id)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, history)
	case errors.Is(err, ErrRepositoryNotFound):
		http.Error(w, "enrolled device not found", http.StatusNotFound)
	default:
		http.Error(w, "device lifecycle history unavailable", http.StatusServiceUnavailable)
	}
}
