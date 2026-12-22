package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestAgentVersionIsRecordedOnlyWithAcceptedEvidence(t *testing.T) {
	bed := newEnrollmentTestBed(t)
	device := enrollMeshTestDevice(t, bed, "device:agent")
	server := newMeshTestServer(t, MeshConfig{Node: &meshTestNode{}, Repository: bed.repo, Now: bed.clock.Now})
	sequence := uint64(contracts.FirstEvidenceSequenceV1)
	send := func(version string, forge bool, want int) {
		t.Helper()
		issued := bed.clock.Now()
		e := contracts.EvidenceEnvelopeV1{EnvelopeHeaderV1: contracts.EnvelopeHeaderV1{SchemaVersion: contracts.EvidenceEnvelopeV1Version, DeploymentID: bed.repo.deploymentID, DeviceID: device.id, SigningKeyID: device.keyID, Sequence: sequence, IssuedAt: issued.Format(time.RFC3339), ExpiresAt: issued.Add(time.Hour).Format(time.RFC3339)}, PayloadSchemaVersion: contracts.TelemetryV2Version}
		setMeshTestPayload(&e, meshTestTelemetry(t, device.id, issued))
		signMeshTestEvidence(t, &e, device.signing)
		if forge {
			setMeshTestPayload(&e, meshTestTelemetry(t, device.id, issued.Add(-time.Minute)))
		} else {
			sequence++
		}
		body, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/v1/evidence", bytes.NewReader(body))
		if version != "" {
			r.Header.Set(contracts.AgentVersionHeader, version)
		}
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), meshPeerContextKey{}, device.peer)))
		if w.Code != want {
			t.Fatalf("evidence with version %q: status=%d want %d: %s", version, w.Code, want, w.Body)
		}
	}
	stored := func() (string, time.Time) {
		t.Helper()
		state, err := bed.repo.DeviceState(t.Context(), device.id)
		if err != nil {
			t.Fatal(err)
		}
		var since time.Time
		if state.AgentVersion != "" {
			if err := bed.db.QueryRow(`SELECT since FROM device_agents WHERE device_id=$1`, device.id).Scan(&since); err != nil {
				t.Fatal(err)
			}
		}
		return state.AgentVersion, since
	}

	send("v1.2.0", true, http.StatusConflict)
	send("", false, http.StatusOK)
	send("<script>", false, http.StatusOK)
	if version, _ := stored(); version != "" {
		t.Fatalf("version %q stored from rejected evidence, a missing header or invalid text", version)
	}
	send("v1.1.0", false, http.StatusOK)
	version, first := stored()
	if version != "v1.1.0" {
		t.Fatalf("version=%q want v1.1.0", version)
	}
	send("v1.1.0", false, http.StatusOK)
	if _, since := stored(); !since.Equal(first) {
		t.Fatal("an unchanged version was written again")
	}
	send("v1.2.0", false, http.StatusOK)
	if version, since := stored(); version != "v1.2.0" || !since.After(first) {
		t.Fatalf("after an upgrade version=%q since=%v", version, since)
	}
	page, err := bed.repo.DeviceStates(t.Context(), "", 10)
	if err != nil || len(page.Devices) != 1 || page.Devices[0].AgentVersion != "v1.2.0" {
		t.Fatalf("device page: %+v %v", page, err)
	}
}
