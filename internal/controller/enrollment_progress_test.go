package controller

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestEnrollmentProgress(t *testing.T) {
	b := newEnrollmentTestBed(t)
	service, err := NewEnrollmentService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	service.Register(mux)
	check := func(mesh, reported bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://console.example.test/admin/enrollment-progress", nil)
		req.Header.Set("Cookie", b.adminHeaders()["Cookie"])
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		want := map[string]bool{"mesh_configured": mesh, "endpoint_reported": reported, "deployment_ca_included": false}
		var got map[string]bool
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &got) != nil || !maps.Equal(got, want) {
			t.Fatalf("unexpected enrollment progress (HTTP %d), want mesh=%t reported=%t", w.Code, mesh, reported)
		}
	}
	check(false, false)
	status, data := b.do(t, http.MethodGet, "/admin/enrollment-installers", nil, b.adminHeaders())
	var list contracts.EnrollmentInstallerListV1
	if status != http.StatusOK || json.Unmarshal(data, &list) != nil || list.Validate() != nil || len(list.Installers) != 0 {
		t.Fatal("new deployment must return an empty installer list")
	}
	service.meshDelivery = &contracts.MeshDeliveryConfigV1{MeshAddress: "must-never-be-returned"}
	check(true, false)
	service.meshDelivery = nil
	device := enrollMeshTestDevice(t, b, "device:progress")
	check(false, false)
	// Only an endpoint-sourced report accepted through ingest completes the step.
	for i, source := range []string{"fixture", "endpoint"} {
		var telemetry contracts.TelemetryV2
		if err := json.Unmarshal(meshTestTelemetry(t, device.id, b.clock.Now()), &telemetry); err != nil {
			t.Fatal(err)
		}
		telemetry.Source = source
		payload, err := json.Marshal(telemetry)
		if err != nil {
			t.Fatal(err)
		}
		issued := b.clock.Now()
		e := contracts.EvidenceEnvelopeV1{EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{SchemaVersion: contracts.EvidenceEnvelopeV1Version,
			DeploymentID: b.repo.deploymentID, DeviceID: device.id, SigningKeyID: device.keyID, Sequence: uint64(i + 2),
			IssuedAt: issued.Format(time.RFC3339), ExpiresAt: issued.Add(time.Hour).Format(time.RFC3339)},
			PayloadSchemaVersion: contracts.TelemetryV2Version}
		setMeshTestPayload(&e, payload)
		signMeshTestEvidence(t, &e, device.signing)
		if _, err := b.repo.AcceptEvidence(context.Background(), e); err != nil {
			t.Fatal(err)
		}
		check(false, source == "endpoint")
	}

	// Migration 033 backfills deployments that reported before the column existed.
	migration, err := os.ReadFile("../../infra/database/migrations/033_first_endpoint_report.sql")
	if err != nil {
		t.Fatal(err)
	}
	backfill := string(migration)[strings.Index(string(migration), "UPDATE"):]
	backfill = backfill[:strings.Index(backfill, ";")]
	// A probe result or key rotation advances last_sequence without evidence.
	if _, err := b.db.Exec(`UPDATE device_enrollments SET first_endpoint_report_at=NULL, last_sequence=last_sequence+1`); err != nil {
		t.Fatal(err)
	}
	check(false, false)
	if _, err := b.db.Exec(backfill); err != nil {
		t.Fatal(err)
	}
	check(false, true)

	// An unreadable report must not turn into a prompt to install again.
	if _, err := b.db.Exec("ALTER TABLE device_enrollments RENAME TO unavailable_enrollments"); err != nil {
		t.Fatal(err)
	}
	if status, _ := b.do(t, http.MethodGet, "/admin/enrollment-progress", nil, b.adminHeaders()); status != http.StatusServiceUnavailable {
		t.Fatalf("unavailable enrollment store returned HTTP %d", status)
	}
}
