package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

// LIF02 #121 at the controller boundary with real PostgreSQL.
func TestSustainabilityAssessmentRoute(t *testing.T) {
	b := newRegistryBed(t)
	ctx := context.Background()
	const device = "device:sus-a"
	enrollTestDevice(t, b.enrollmentTestBed, device)
	data, err := os.ReadFile("../../packages/contracts/fixtures/sustainability/factors-synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	factors, err := lifecycle.LoadFactorSet(data)
	if err != nil {
		t.Fatal(err)
	}
	f := func(v float64) *float64 { return &v }
	storage := "storage"
	request := func() contracts.SustainabilityAssessmentRequestV1 {
		return contracts.SustainabilityAssessmentRequestV1{SchemaVersion: contracts.SustainabilityAssessmentRequestV1Version,
			MethodologyVersion: contracts.SustainabilityMethodologyV1, DeviceID: device, Action: "repair", DeviceClass: "laptop",
			PartCategory: &storage, GridRegion: "test", HorizonMonths: f(24), CurrentEnergyKWhPerYear: f(50), ReplacementEnergyKWhPerYear: f(40)}
	}
	if _, err := b.repo.AssessSustainability(ctx, factors, contracts.SustainabilityAssessmentRequestV1{}); !errors.Is(err, contracts.SustainabilityRejectionInvalidRequest) {
		t.Fatalf("malformed request: %v", err)
	}
	unknown := request()
	unknown.DeviceID = "device:sus-missing"
	if _, err := b.repo.AssessSustainability(ctx, factors, unknown); !errors.Is(err, ErrRepositoryNotFound) {
		t.Fatalf("unknown device: %v", err)
	}

	service, err := NewDeviceStateService(b.repo, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(Config{MaxDevices: 1, Auth: b.admin, DeviceState: service}).Handler()
	admin, csrf := b.addSession(t, "admin:sus-route", auth.RoleAdmin, 0)
	viewer, viewerCSRF := b.addSession(t, "viewer:sus-route", auth.RoleViewer, 0)
	call := func(path string, body any, cookie, token string, want int) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "__Host-device-audit-session", Value: cookie})
		}
		if token != "" {
			req.Header.Set("Origin", "https://console.example.test")
			req.Header.Set("X-CSRF-Token", token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("POST %s: %d want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	path := "/console/api/devices/" + device + "/sustainability-assessments"
	decode := func(raw []byte) contracts.SustainabilityAssessmentV1 {
		t.Helper()
		var out contracts.SustainabilityAssessmentV1
		if err := json.Unmarshal(raw, &out); err != nil || out.Validate() != nil {
			t.Fatalf("served assessment %s: %v", raw, err)
		}
		return out
	}

	// Without a configured factor set nothing is invented.
	served := decode(call(path, request(), admin, csrf, http.StatusOK))
	if served.Status != "insufficient_evidence" || len(served.Reasons) != 1 || served.Reasons[0] != contracts.SustainabilityReasonFactorSetMissing ||
		served.CarbonAvoidedKGCO2e != nil || served.FactorSetSHA256 != nil {
		t.Fatalf("no factor set: %+v", served)
	}

	service.UseSustainabilityFactors(factors)
	call(path, request(), "", "", http.StatusUnauthorized)
	call(path, request(), viewer, viewerCSRF, http.StatusForbidden)
	call("/console/api/devices/device:sus-b/sustainability-assessments", request(), admin, csrf, http.StatusBadRequest)
	call(path+"?x=1", request(), admin, csrf, http.StatusBadRequest)
	call(path, map[string]any{"schema_version": contracts.SustainabilityAssessmentRequestV1Version}, admin, csrf, http.StatusBadRequest)
	bad := request()
	bad.CurrentEnergyKWhPerYear = f(-1)
	call(path, bad, admin, csrf, http.StatusBadRequest)
	call("/console/api/devices/device:sus-missing/sustainability-assessments", unknown, admin, csrf, http.StatusNotFound)

	served = decode(call(path, request(), admin, csrf, http.StatusOK))
	if served.Status != "complete" || *served.FactorSetSHA256 != factors.SHA256 || served.CarbonAvoidedKGCO2e.Point != 232 || len(served.FactorsUsed) != 5 {
		t.Fatalf("complete assessment: %+v", served)
	}
	incompatible := request()
	incompatible.MethodologyVersion = "device-sustainability.v2"
	served = decode(call(path, incompatible, admin, csrf, http.StatusOK))
	if served.Status != "insufficient_evidence" || served.Reasons[0] != contracts.SustainabilityReasonMethodologyMismatch || served.ScorePercent != nil {
		t.Fatalf("incompatible methodology: %+v", served)
	}
}
