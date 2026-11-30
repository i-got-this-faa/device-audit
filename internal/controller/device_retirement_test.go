package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SEC11 #133: retirement, removal and key history against real PostgreSQL.

func lifecycleBody(device, reason string) string {
	b, _ := json.Marshal(DeviceLifecycleRequestV1{SchemaVersion: DeviceLifecycleRequestVersion, DeviceID: device, ReasonReference: reason})
	return string(b)
}

func TestDeviceRetirementRemovalAndKeyHistory(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	device := enrollMeshTestDevice(t, b, "device:sec11-a")
	other := enrollMeshTestDevice(t, b, "device:sec11-b")
	service, err := NewRevocationService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, Revocation: service}).Handler()
	viewer, viewerCSRF := b.addSession(t, "viewer:sec11", auth.RoleViewer, 0)
	staleAdmin, staleCSRF := b.addSession(t, "admin:stale", auth.RoleAdmin, 6*time.Minute)
	const origin = "https://console.example.test"
	call := func(method, target, body, session, csrf string, want int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Accept", "application/json")
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", origin)
		}
		if session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: session})
		}
		r.Header.Set("X-CSRF-Token", csrf)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: %d want %d: %s", method, target, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	retire := "/console/api/devices/" + device.id + "/retirement"
	remove := "/console/api/devices/" + device.id + "/removal"
	history := "/console/api/devices/" + device.id + "/lifecycle-history"
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := b.db.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Authorization and request shape. Nothing is written by a refused request.
	body := lifecycleBody(device.id, "decommission:7")
	call(http.MethodPost, retire, body, "", "", http.StatusUnauthorized)
	call(http.MethodPost, retire, body, viewer, viewerCSRF, http.StatusForbidden)
	call(http.MethodPost, retire, body, staleAdmin, staleCSRF, http.StatusForbidden)
	call(http.MethodPost, retire, body, b.session, "wrong", http.StatusForbidden)
	call(http.MethodPost, retire+"?deployment_id=deployment:other", body, b.session, b.csrf, http.StatusForbidden)
	for _, bad := range []string{
		lifecycleBody("device:sec11-b", "x:1"), body + "{}", strings.Replace(body, `"reason_reference"`, `"actor_subject":"forged","reason_reference"`, 1),
		strings.Replace(body, "decommission:7", "bad reason", 1), strings.Replace(body, DeviceLifecycleRequestVersion, "v0", 1),
		// The shared contract refuses ambiguous bodies: a repeated key (the last
		// would otherwise win), a differently cased key and a null field (#314).
		strings.Replace(body, `"device_id"`, `"device_id":"device:sec11-b","device_id"`, 1),
		strings.Replace(body, `"device_id"`, `"Device_id"`, 1),
		strings.Replace(body, `"reason_reference":"decommission:7"`, `"reason_reference":null`, 1),
	} {
		call(http.MethodPost, retire, bad, b.session, b.csrf, http.StatusBadRequest)
	}
	call(http.MethodPost, "/console/api/devices/device:unknown/retirement", lifecycleBody("device:unknown", "x:1"), b.session, b.csrf, http.StatusNotFound)
	call(http.MethodPost, remove, body, b.session, b.csrf, http.StatusConflict) // active devices cannot be removed
	if count(`SELECT count(*) FROM device_lifecycle_events`) != 0 {
		t.Fatal("refused request wrote a lifecycle event")
	}
	requireAdmitted(t, b.repo, device, true)

	// Retirement withdraws admission, ends the key and records the actor.
	var event DeviceLifecycleEventV1
	if err := json.Unmarshal(call(http.MethodPost, retire, body, b.session, b.csrf, http.StatusCreated), &event); err != nil {
		t.Fatal(err)
	}
	if event.Action != DeviceActionRetire || event.ActorSubject != "admin:test" || event.ReasonReference != "decommission:7" || !event.OccurredAt.Equal(b.clock.Now()) {
		t.Fatalf("retirement record: %+v", event)
	}
	requireAdmitted(t, b.repo, device, false)
	requireAdmitted(t, b.repo, other, true)
	requireRepositoryRejection(t, evidenceErr(b.repo.AcceptEvidence(ctx, meshReplayEvidence(t, b, device, 2))), contracts.EnvelopeRejectionRevokedKey)
	var hist DeviceLifecycleHistoryV1
	if err := json.Unmarshal(call(http.MethodGet, history, "", viewer, viewerCSRF, http.StatusOK), &hist); err != nil {
		t.Fatal(err)
	}
	// What the console serves satisfies the shared contract, not only the shape.
	if err := hist.Validate(); err != nil {
		t.Fatalf("served history violates the contract: %v", err)
	}
	if err := event.Validate(); err != nil {
		t.Fatalf("served event violates the contract: %v", err)
	}
	if hist.State != DeviceStateRetired || len(hist.Keys) != 1 || hist.Keys[0].EndReason != "retired" || hist.Keys[0].EndedAt == nil ||
		hist.Keys[0].ActorSubject != "admin:test" || len(hist.Events) != 1 || hist.EvidenceCleanup != nil {
		t.Fatalf("history after retirement: %+v", hist)
	}

	// Repeats return the original record and add nothing; a later revoke conflicts.
	b.clock.Advance(time.Minute)
	var again DeviceLifecycleEventV1
	if err := json.Unmarshal(call(http.MethodPost, retire, lifecycleBody(device.id, "other:reason"), b.session, b.csrf, http.StatusOK), &again); err != nil {
		t.Fatal(err)
	}
	if again.ReasonReference != event.ReasonReference || !again.OccurredAt.Equal(event.OccurredAt) || count(`SELECT count(*) FROM device_lifecycle_events`) != 1 {
		t.Fatalf("repeat changed the record: %+v", again)
	}
	revoke := "/console/api/devices/" + device.id + "/revocation"
	call(http.MethodPost, revoke, string(mustJSON(revocationRequest(device.id, "incident:1"))), b.session, b.csrf, http.StatusConflict)

	// Removal needs retirement, schedules cleanup and is idempotent.
	var removed DeviceLifecycleEventV1
	if err := json.Unmarshal(call(http.MethodPost, remove, lifecycleBody(device.id, "decommission:8"), b.session, b.csrf, http.StatusCreated), &removed); err != nil {
		t.Fatal(err)
	}
	if removed.Action != DeviceActionRemove || removed.EvidenceCleanup == nil || removed.EvidenceCleanup.CompletedAt != nil {
		t.Fatalf("removal record: %+v", removed)
	}
	call(http.MethodPost, remove, lifecycleBody(device.id, "decommission:9"), b.session, b.csrf, http.StatusOK)
	call(http.MethodPost, retire, body, b.session, b.csrf, http.StatusOK) // still the original retirement
	if count(`SELECT count(*) FROM device_lifecycle_events`) != 2 {
		t.Fatal("repeats added events")
	}
	// The unrelated device is untouched.
	if count(`SELECT count(*) FROM device_key_history WHERE device_id=$1 AND ended_at IS NULL`, other.id) != 1 ||
		count(`SELECT count(*) FROM device_enrollments WHERE device_id=$1 AND revoked_at IS NULL`, other.id) != 1 {
		t.Fatal("another device was changed")
	}

	// The database refuses to rewrite history or to resurrect the device.
	for _, statement := range []string{
		`UPDATE device_enrollments SET revoked_at=NULL WHERE device_id='device:sec11-a'`,
		`UPDATE device_enrollments SET revoked_at=now() WHERE device_id='device:sec11-a'`,
		`UPDATE device_enrollments SET signing_key_id='ed25519:` + strings.Repeat("a", 64) + `' WHERE device_id='device:sec11-a'`,
		`UPDATE device_key_history SET ended_at=NULL, end_reason=NULL WHERE device_id='device:sec11-a'`,
		`UPDATE device_key_history SET end_reason='revoked' WHERE device_id='device:sec11-a'`,
		`DELETE FROM device_key_history WHERE device_id='device:sec11-a'`,
		`UPDATE device_lifecycle_events SET reason_reference='x'`, `DELETE FROM device_lifecycle_events`,
		`UPDATE device_evidence_cleanup SET complete_after=complete_after + interval '1 day'`, `DELETE FROM device_evidence_cleanup`,
	} {
		if _, err := b.db.Exec(statement); err == nil {
			t.Fatalf("database allowed %s", statement)
		}
	}
	requireAdmitted(t, b.repo, device, false)
}

func mustJSON(v any) []byte {
	data, _ := json.Marshal(v)
	return data
}

// Removal schedules cleanup but never deletes evidence early or evidence of
// another device. The cleanup completes only after the SEC10 purge has run.
func TestDeviceRemovalCleanupScheduleRespectsRetention(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const a, c = "device:sec11-ev-a", "device:sec11-ev-b"
	keysA, keysC := enrollTestDevice(t, b, a), enrollTestDevice(t, b, c)
	acceptTelemetrySample(t, b, a, keysA, 2, b.clock.Now().Add(time.Minute), nil)
	// Sequence 3 for the second device: audit evidence source references are not
	// device-scoped today, so two devices cannot both store sequence 2.
	acceptTelemetrySample(t, b, c, keysC, 2, b.clock.Now().Add(time.Minute), nil)
	acceptTelemetrySample(t, b, c, keysC, 3, b.clock.Now().Add(2*time.Minute), nil)
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:sec11"}
	start := b.clock.Now()
	for _, e := range []struct {
		id, device string
		seq        uint64
	}{{"ev:sec11:a", a, 2}, {"ev:sec11:c", c, 3}} {
		if _, _, err := b.repo.StoreAuditEvidence(ctx, contracts.AuditEvidenceStoreRequestV1{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: e.id,
			Kind: contracts.AuditEvidenceTelemetry, DeviceID: e.device, Sequence: e.seq, RetentionExpiresAt: start.Add(48 * time.Hour)}, actor); err != nil {
			t.Fatal(err)
		}
	}
	req := DeviceLifecycleRequestV1{SchemaVersion: DeviceLifecycleRequestVersion, DeviceID: a, ReasonReference: "decommission:1"}
	if _, _, err := b.repo.RemoveDevice(ctx, req, "https://id.example.test", "admin:sec11"); err != ErrDeviceLifecycleConflict {
		t.Fatalf("remove of an active device: %v", err)
	}
	if _, _, err := b.repo.RetireDevice(ctx, req, "https://id.example.test", "admin:sec11"); err != nil {
		t.Fatal(err)
	}
	removed, created, err := b.repo.RemoveDevice(ctx, req, "https://id.example.test", "admin:sec11")
	if err != nil || !created || removed.EvidenceCleanup == nil || !removed.EvidenceCleanup.CompleteAfter.Equal(start.Add(48*time.Hour)) {
		t.Fatalf("remove: %+v created=%v err=%v", removed, created, err)
	}
	count := func(query string) int {
		t.Helper()
		var n int
		if err := b.db.QueryRow(query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Inside retention nothing is purged and the cleanup cannot complete.
	if n, err := b.repo.PurgeExpiredAuditEvidence(ctx, 0); err != nil || n != 0 {
		t.Fatalf("purged %d inside retention: %v", n, err)
	}
	if n, err := b.repo.CompleteDeviceEvidenceCleanups(ctx); err != nil || n != 0 {
		t.Fatalf("completed %d before retention ended: %v", n, err)
	}
	if count(`SELECT count(*) FROM audit_evidence`) != 2 {
		t.Fatal("evidence removed inside retention")
	}
	// After retention both devices' evidence is purged by the existing job; only
	// the removed device's cleanup completes, and the tombstones stay.
	b.clock.Advance(49 * time.Hour)
	if n, err := b.repo.PurgeExpiredAuditEvidence(ctx, 0); err != nil || n != 2 {
		t.Fatalf("purged %d after retention: %v", n, err)
	}
	if n, err := b.repo.CompleteDeviceEvidenceCleanups(ctx); err != nil || n != 1 {
		t.Fatalf("completed %d: %v", n, err)
	}
	if n, _ := b.repo.CompleteDeviceEvidenceCleanups(ctx); n != 0 {
		t.Fatal("a completed cleanup was completed again")
	}
	hist, err := b.repo.DeviceLifecycleHistory(ctx, a)
	if err != nil || hist.State != DeviceStateRemoved || hist.EvidenceCleanup == nil || hist.EvidenceCleanup.CompletedAt == nil {
		t.Fatalf("history: %+v err=%v", hist, err)
	}
	if err := hist.Validate(); err != nil {
		t.Fatalf("removed history violates the contract: %v", err)
	}
	if count(`SELECT count(*) FROM audit_evidence_tombstones`) != 2 || count(`SELECT count(*) FROM device_evidence_cleanup`) != 1 {
		t.Fatal("tombstones or cleanup rows wrong")
	}
}

// Revocation (SEC09) ends the key's history, and a revoked device can then be
// removed but never retired into a different record.
func TestRevokedDeviceKeyHistoryAndRemoval(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	device := enrollMeshTestDevice(t, b, "device:sec11-rev")
	if _, _, err := b.repo.RevokeDevice(ctx, revocationRequest(device.id, "incident:11"), "https://id.example.test", "admin:rev"); err != nil {
		t.Fatal(err)
	}
	hist, err := b.repo.DeviceLifecycleHistory(ctx, device.id)
	if err != nil || hist.State != DeviceStateRevoked || len(hist.Keys) != 1 || hist.Keys[0].EndReason != "revoked" || hist.Keys[0].ActorSubject != "admin:rev" {
		t.Fatalf("history after revoke: %+v err=%v", hist, err)
	}
	req := DeviceLifecycleRequestV1{SchemaVersion: DeviceLifecycleRequestVersion, DeviceID: device.id, ReasonReference: "decommission:2"}
	if _, created, err := b.repo.RemoveDevice(ctx, req, "https://id.example.test", "admin:rev"); err != nil || !created {
		t.Fatalf("remove revoked device: created=%v err=%v", created, err)
	}
	if _, _, err := b.repo.RetireDevice(ctx, req, "https://id.example.test", "admin:rev"); err != ErrDeviceLifecycleConflict {
		t.Fatalf("retire after removal: %v", err)
	}
	hist, _ = b.repo.DeviceLifecycleHistory(ctx, device.id)
	if hist.State != DeviceStateRemoved || hist.Keys[0].EndReason != "revoked" {
		t.Fatalf("history after removal: %+v", hist)
	}
	if err := hist.Validate(); err != nil {
		t.Fatalf("revoked then removed history violates the contract: %v", err)
	}
}
