package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestAuditEvidenceRetentionPurgesOnlyEligibleRecordsAndLeavesTombstones(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:ret-a"
	keys := enrollTestDevice(t, b, device)
	for seq := uint64(2); seq <= 4; seq++ {
		acceptTelemetrySample(t, b, device, keys, seq, b.clock.Now().Add(time.Minute), nil)
	}
	actor := contracts.ModelActorV1{Issuer: "https://id.example.test", Subject: "admin:ret"}
	start := b.clock.Now()
	store := func(id string, seq uint64, retention time.Duration) {
		t.Helper()
		if _, _, err := b.repo.StoreAuditEvidence(ctx, contracts.AuditEvidenceStoreRequestV1{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: id,
			Kind: contracts.AuditEvidenceTelemetry, DeviceID: device, Sequence: seq, RetentionExpiresAt: start.Add(retention)}, actor); err != nil {
			t.Fatalf("store %s: %v", id, err)
		}
	}
	store("ev:ret:short", 2, time.Hour)
	store("ev:ret:mid", 3, 2*time.Hour)
	store("ev:ret:long", 4, 30*24*time.Hour)
	auditKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x52}, ed25519.SeedSize))
	auditPub := auditKey.Public().(ed25519.PublicKey)
	manifest, _, err := b.repo.CreateAuditManifest(ctx, contracts.AuditManifestRequestV1{SchemaVersion: contracts.AuditManifestRequestV1Version, ManifestID: "manifest:ret:1",
		PolicyVersion: contracts.AuditManifestPolicyV1, ExpiresAt: start.Add(time.Hour).UTC().Truncate(time.Second), EvidenceIDs: []string{"ev:ret:short"}}, auditKey, actor)
	if err != nil {
		t.Fatal(err)
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := b.db.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	purge := func(limit int) int {
		t.Helper()
		n, err := b.repo.PurgeExpiredAuditEvidence(ctx, limit)
		if err != nil {
			t.Fatalf("purge: %v", err)
		}
		return n
	}

	// Inside retention nothing is purged, and the database refuses a delete
	// without a tombstone or before the end of retention.
	if n := purge(0); n != 0 {
		t.Fatalf("purged %d records inside retention", n)
	}
	b.clock.Advance(time.Hour - time.Second)
	if n := purge(0); n != 0 {
		t.Fatalf("purged %d records one second before the boundary", n)
	}
	if _, err := b.db.Exec(`DELETE FROM audit_evidence WHERE evidence_id='ev:ret:short'`); err == nil {
		t.Fatal("a delete without a tombstone was allowed")
	}
	if _, err := b.db.Exec(`INSERT INTO audit_evidence_tombstones SELECT deployment_id, evidence_id, kind, schema_version, device_id, sha256, octet_length(content),
		stored_at, retention_expires_at, retention_expires_at - interval '1 second', 'retention_ended', 'x' FROM audit_evidence WHERE evidence_id='ev:ret:short'`); err == nil {
		t.Fatal("a tombstone dated before the end of retention was accepted")
	}
	if got := count(`SELECT count(*) FROM audit_evidence`); got != 3 {
		t.Fatalf("evidence rows=%d", got)
	}

	// The exact boundary instant makes a record eligible; others stay.
	b.clock.Advance(time.Second)
	if n := purge(0); n != 1 {
		t.Fatalf("purged %d at the boundary, want 1", n)
	}
	if n := purge(0); n != 0 {
		t.Fatalf("a repeat run purged %d more", n)
	}
	if got := count(`SELECT count(*) FROM audit_evidence`); got != 2 {
		t.Fatalf("evidence rows=%d", got)
	}
	tombstone, err := b.repo.AuditEvidenceTombstone(ctx, "ev:ret:short", "")
	if err != nil {
		t.Fatal(err)
	}
	if tombstone.Reason != contracts.AuditEvidencePurgeReasonRetentionEnded || tombstone.ScheduleVersion != contracts.AuditEvidenceRetentionScheduleV1 ||
		tombstone.ContentsEstablished || !tombstone.PurgedAt.Equal(b.clock.Now().UTC()) || !tombstone.RetentionExpiresAt.Equal(start.Add(time.Hour).UTC()) ||
		tombstone.DeviceID != device || len(tombstone.RecordedSHA256) != 64 || tombstone.SizeBytes == 0 {
		t.Fatalf("tombstone: %+v", tombstone)
	}
	if _, err := b.repo.AuditEvidenceTombstone(ctx, "ev:ret:mid", ""); !errors.Is(err, contracts.AuditEvidenceRejectionNotFound) {
		t.Fatalf("tombstone for retained evidence: %v", err)
	}
	if _, err := b.repo.AuditEvidenceTombstone(ctx, "ev:ret:short", "device:other"); !errors.Is(err, contracts.AuditEvidenceRejectionWrongScope) {
		t.Fatalf("tombstone of another device: %v", err)
	}

	// Purged bytes read as expired, not absent. Unknown IDs stay not found. The
	// signed manifest and its reference remain.
	if _, _, err := b.repo.AuditEvidenceContent(ctx, "ev:ret:short", ""); !errors.Is(err, contracts.AuditEvidenceRejectionExpired) {
		t.Fatalf("purged content: %v", err)
	}
	if _, err := b.repo.AuditEvidenceMetadata(ctx, "ev:ret:short"); !errors.Is(err, contracts.AuditEvidenceRejectionExpired) {
		t.Fatalf("purged metadata: %v", err)
	}
	if _, err := b.repo.AuditEvidenceMetadata(ctx, "ev:ret:unknown"); !errors.Is(err, contracts.AuditEvidenceRejectionNotFound) {
		t.Fatalf("unknown metadata: %v", err)
	}
	if got := count(`SELECT count(*) FROM audit_manifests`) + count(`SELECT count(*) FROM audit_manifest_evidence`); got != 2 {
		t.Fatalf("manifest rows after purge=%d", got)
	}
	report, err := b.repo.VerifyAuditManifest(ctx, manifest.ManifestID, auditPub)
	if err != nil || report.EvidenceStatus != "evidence_expired" || report.EvidenceStatus == "verified" {
		t.Fatalf("verification after purge: %+v err=%v", report, err)
	}

	// Tombstones and the purged ID are immutable and never reused.
	for _, statement := range []string{`UPDATE audit_evidence_tombstones SET reason='retention_ended'`, `DELETE FROM audit_evidence_tombstones`} {
		if _, err := b.db.Exec(statement); err == nil {
			t.Fatalf("%s was allowed", statement)
		}
	}
	if _, _, err := b.repo.StoreAuditEvidence(ctx, contracts.AuditEvidenceStoreRequestV1{SchemaVersion: contracts.AuditEvidenceStoreV1Version, EvidenceID: "ev:ret:short",
		Kind: contracts.AuditEvidenceTelemetry, DeviceID: device, Sequence: 2, RetentionExpiresAt: b.clock.Now().Add(time.Hour)}, actor); !errors.Is(err, contracts.AuditEvidenceRejectionConflict) {
		t.Fatalf("re-storing a purged ID: %v", err)
	}

	// An interrupted run changes nothing: the batch commits whole or not at all.
	b.clock.Advance(24 * time.Hour)
	for _, statement := range []string{`CREATE FUNCTION fail_purge() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'interrupted'; END $$`,
		`CREATE TRIGGER zz_fail_purge BEFORE DELETE ON audit_evidence FOR EACH ROW WHEN (OLD.evidence_id = 'ev:ret:mid') EXECUTE FUNCTION fail_purge()`} {
		if _, err := b.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := b.repo.PurgeExpiredAuditEvidence(ctx, 10); err == nil || n != 0 {
		t.Fatalf("interrupted purge: n=%d err=%v", n, err)
	}
	if got := count(`SELECT count(*) FROM audit_evidence`); got != 2 {
		t.Fatalf("interrupted run left %d rows", got)
	}
	if got := count(`SELECT count(*) FROM audit_evidence_tombstones`); got != 1 {
		t.Fatalf("interrupted run left %d tombstones", got)
	}
	if _, err := b.db.Exec(`DROP TRIGGER zz_fail_purge ON audit_evidence`); err != nil {
		t.Fatal(err)
	}
	if n := purge(10); n != 1 {
		t.Fatalf("resumed run purged %d, want 1", n)
	}
	if got := count(`SELECT count(*) FROM audit_evidence WHERE evidence_id='ev:ret:long'`); got != 1 {
		t.Fatal("evidence still inside retention was purged")
	}

	// Batching purges everything eligible across several transactions.
	b.clock.Advance(31 * 24 * time.Hour)
	if n := purge(1); n != 1 {
		t.Fatalf("batched purge=%d", n)
	}
	if rows, tombstones := count(`SELECT count(*) FROM audit_evidence`), count(`SELECT count(*) FROM audit_evidence_tombstones`); rows != 0 || tombstones != 3 {
		t.Fatalf("rows=%d tombstones=%d", rows, tombstones)
	}

	// The tombstone route is a viewer read and carries no content or source.
	service, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, DeviceState: service}).Handler()
	viewer, _ := b.addSession(t, "viewer:ret", auth.RoleViewer, 0)
	get := func(path string, want int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: viewer})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("GET %s: %d want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	body := get("/console/api/audit-evidence/ev:ret:short/tombstone", http.StatusOK)
	for _, want := range []string{`"contents_established":false`, `"reason":"retention_ended"`, `"recorded_sha256"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("tombstone body lacks %s: %s", want, body)
		}
	}
	for _, forbidden := range []string{"source", "content\"", "actor", "stored_by"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("tombstone body leaks %q: %s", forbidden, body)
		}
	}
	get("/console/api/audit-evidence/ev:ret:short", http.StatusGone)
	get("/console/api/audit-evidence/ev:ret:unknown/tombstone", http.StatusNotFound)
	get("/console/api/audit-evidence/ev:ret:short/tombstone?device_id=device:other", http.StatusForbidden)
}
