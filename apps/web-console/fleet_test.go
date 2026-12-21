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
)

type fakeFleetStore struct {
	lastDevicesQuery FleetDevicesQuery
	lastDiagQuery    FleetDiagnosticsQuery
	cohortCalls      int
	failDevices      error
	failDiags        error
	failCohorts      error
	devices          FleetDevicesResponse
	diagnostics      FleetDiagnosticsResponse
	cohorts          contracts.ComponentCohortsV1
	batch            contracts.ComponentBatchRecommendationsV1
}

func (f *fakeFleetStore) FleetDevices(_ context.Context, q FleetDevicesQuery) (FleetDevicesResponse, error) {
	f.lastDevicesQuery = q
	if q.DeploymentID != "" && q.DeploymentID != "deployment:test" {
		return FleetDevicesResponse{}, ErrFleetScopeDenied
	}
	if f.failDevices != nil {
		return FleetDevicesResponse{}, f.failDevices
	}
	resp := f.devices
	resp.Scope = q.Scope
	resp.GroupID = q.GroupID
	resp.NetworkSegmentID = q.NetworkSegmentID
	resp.DeviceID = q.DeviceID
	if q.Scope == FleetScopeGroup && q.GroupID == "group:empty" {
		resp.EmptyGroup = true
		resp.TotalMatching = 0
		resp.Devices = nil
	}
	return resp, nil
}

func (f *fakeFleetStore) FleetDiagnostics(_ context.Context, q FleetDiagnosticsQuery) (FleetDiagnosticsResponse, error) {
	f.lastDiagQuery = q
	if q.DeploymentID != "" && q.DeploymentID != "deployment:test" {
		return FleetDiagnosticsResponse{}, ErrFleetScopeDenied
	}
	if f.failDiags != nil {
		return FleetDiagnosticsResponse{}, f.failDiags
	}
	return f.diagnostics, nil
}

func (f *fakeFleetStore) FleetCohortTrends(_ context.Context, _ contracts.ComponentCohortsRequestV1) (contracts.ComponentCohortsV1, contracts.ComponentBatchRecommendationsV1, error) {
	f.cohortCalls++
	if f.failCohorts != nil {
		return contracts.ComponentCohortsV1{}, contracts.ComponentBatchRecommendationsV1{}, f.failCohorts
	}
	return f.cohorts, f.batch, nil
}

type fakeInventoryDeviceReader struct {
	state contracts.DeviceStateV1
	rev   contracts.InventoryRecordV1
	found bool
	err   error
}

func (f fakeInventoryDeviceReader) DeviceStates(context.Context, string, int) (contracts.DeviceStatePageV1, error) {
	return contracts.DeviceStatePageV1{Devices: []contracts.DeviceStateV1{f.state}}, nil
}

func (f fakeInventoryDeviceReader) DeviceState(context.Context, string) (contracts.DeviceStateV1, error) {
	return f.state, nil
}

func (f fakeInventoryDeviceReader) TelemetryHistory(context.Context, string, time.Time, time.Time, string, int) (contracts.TelemetryHistoryV1, error) {
	return contracts.TelemetryHistoryV1{}, nil
}

func (f fakeInventoryDeviceReader) LatestDeviceInventory(context.Context, string) (contracts.InventoryRecordV1, bool, error) {
	return f.rev, f.found, f.err
}

func (f fakeInventoryDeviceReader) LatestDeviceInventories(_ context.Context, ids []string) (map[string]contracts.InventoryRecordV1, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]contracts.InventoryRecordV1{}
	if f.found {
		for _, id := range ids {
			if id == f.rev.DeviceID {
				out[id] = f.rev
			}
		}
	}
	return out, nil
}

func TestFleetViewRolesScopesDeduplicationAndValidation(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	rate := 50.0
	delta := 50.0
	zero := 0.0
	baseCount := 2
	baseAffected := 0
	store := &fakeFleetStore{
		devices: FleetDevicesResponse{
			SchemaVersion: FleetDevicesSchemaV1,
			TotalMatching: 2,
			Limit:         2,
			Filters: FleetFilterOptions{
				Groups:          []string{"group:alpha", "group:empty"},
				NetworkSegments: []string{"seg:core"},
				ComponentTypes:  []string{"storage"},
			},
			Metadata: FleetMetadataSummary{
				EnrolledDevicesInScope:      3,
				InventoriedDevicesInScope:   2,
				MissingInventoryDevices:     1,
				ComponentsWithoutModelCount: 1,
			},
			Devices: []FleetDeviceSummary{
				{
					DeviceID:         "device:a",
					Name:             "lab-a-001",
					GroupID:          "group:alpha",
					NetworkSegmentID: "seg:core",
					HasInventory:     true,
					Components: []InventoryComponentRow{
						{ID: "storage:disk-0", Type: "storage", Model: "PM9A3"},
						{ID: "network-0", Type: "network", MissingModel: true},
					},
					MissingModelCount: 1,
				},
			},
		},
		diagnostics: FleetDiagnosticsResponse{
			SchemaVersion:             FleetDiagnosticsSchemaV1,
			TotalAssignments:          2,
			Limit:                     2,
			RawEvidenceCount:          3,
			DeduplicatedEvidenceCount: 1,
			DuplicateEvidenceRemoved:  2,
			Diagnostics: []FleetDiagnosticEntry{
				{
					AssignmentID:             "asg:1",
					DeviceID:                 "device:a",
					ProbeID:                  contracts.DiagnosticProbeStorageHealthV1,
					Status:                   "succeeded",
					IssuedAt:                 now.Add(-time.Hour).Format(time.RFC3339),
					RawEvidenceCount:         3,
					DeduplicatedEvidence:     1,
					DuplicateEvidenceRemoved: 2,
					ManifestID:               "man:a1",
				},
			},
		},
		cohorts: contracts.ComponentCohortsV1{
			Schema: contracts.ComponentCohortsSchemaV1,
			Status: contracts.ComponentCohortStatusComplete,
			Denominators: contracts.ComponentCohortDenominatorsV1{
				CurrentDuplicateReportsRemoved:  2,
				BaselineDuplicateReportsRemoved: 0,
				ComponentsWithoutModelCount:     1,
				MissingInventoryDevices:         1,
			},
			Cohorts: []contracts.ComponentCohortV1{
				{
					CohortID:                        "component:storage:PM9A3",
					GroupBy:                         contracts.ComponentCohortGroupByComponent,
					ComponentType:                   "storage",
					ComponentModel:                  "PM9A3",
					Status:                          contracts.ComponentCohortStatusComplete,
					Classification:                  contracts.ComponentCohortClassSharedFailure,
					InventoriedDevices:              2,
					ComponentInstances:              2,
					CurrentAffectedDevices:          1,
					CurrentDeduplicatedFailures:     1,
					CurrentDuplicateReportsRemoved:  2,
					CurrentFailureRatePercent:       &rate,
					BaselineInventoriedDevices:      &baseCount,
					BaselineAffectedDevices:         &baseAffected,
					BaselineDeduplicatedFailures:    &baseAffected,
					BaselineDuplicateReportsRemoved: &baseAffected,
					BaselineFailureRatePercent:      &zero,
					ChangePercentagePoints:          &delta,
					Evidence: []contracts.ComponentCohortFailureEvidenceV1{
						{
							EvidenceID:           "ev:1",
							DeviceID:             "device:a",
							ComponentID:          "storage:disk-0",
							Window:               contracts.ComponentCohortWindowCurrent,
							ObservedAt:           now.Add(-time.Hour),
							SourceKind:           contracts.ComponentFailureSourceDiagnostic,
							SourceReference:      "storage_health.v1/asg:1",
							EvidenceSHA256:       strings.Repeat("ab", 32),
							ManifestID:           "man:a1",
							AssignmentID:         "asg:1",
							DuplicateReportCount: 2,
						},
					},
				},
			},
		},
		batch: contracts.ComponentBatchRecommendationsV1{
			SchemaVersion: contracts.ComponentBatchRecommendationsSchemaV1,
			PolicyVersion: contracts.ComponentBatchRecommendationsPolicyV1,
			Status:        contracts.ComponentBatchRecommendationStatusComplete,
			Recommendations: []contracts.ComponentBatchRecommendationV1{
				{
					BatchID:                    "batch:1",
					CohortID:                   "component:storage:PM9A3",
					ComponentType:              "storage",
					ComponentModel:             "PM9A3",
					Status:                     "insufficient_evidence",
					Action:                     "monitor",
					AffectedDeviceCount:        1,
					CurrentFailureRatePercent:  &rate,
					BaselineFailureRatePercent: &zero,
					ChangePercentagePoints:     &delta,
					CurrentSamplingCoverage: contracts.ComponentBatchWindowSamplingCoverageV1{
						WindowDays: 14, Devices: 2, MinimumSampledDaysPerDevice: 14, MaximumSampledDaysPerDevice: 14,
					},
					Rationale:   []string{"deduplicated evidence linked"},
					Uncertainty: []string{"threshold not met"},
				},
			},
		},
	}

	// Viewer sees hierarchy & deduplicated diagnostics, but cohorts/batch requests are denied.
	view, status, err := Fleet(context.Background(), store, url.Values{"limit": {"2"}}, false, now)
	if err != nil || status != http.StatusOK || !view.CohortsDenied || store.cohortCalls != 0 {
		t.Fatalf("viewer fleet = (%+v, %d, %v), cohortCalls=%d", view, status, err, store.cohortCalls)
	}
	rec := httptest.NewRecorder()
	WritePage(rec, status, Page{
		Title:     "Fleet",
		Section:   "fleet",
		Subject:   "viewer@test",
		Role:      "viewer",
		CSRFToken: "csrf-1",
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		Fleet:     view,
	})
	body := rec.Body.String()
	if !strings.Contains(body, `"Name":"lab-a-001"`) {
		t.Fatalf("viewer fleet omitted device name: %s", body)
	}
	if !strings.Contains(body, `"CohortsDenied":true`) || !strings.Contains(body, "/console/devices/device:a/diagnostics") || strings.Contains(body, "component:storage:PM9A3") {
		t.Fatalf("viewer HTML leaked cohorts or omitted diagnostic link:\n%s", body)
	}

	// Admin renders cohorts, batch recommendations, deduplication removal, and audit manifest links.
	view, status, err = Fleet(context.Background(), store, url.Values{"scope": {"enterprise"}}, true, now)
	if err != nil || status != http.StatusOK || view.CohortsDenied || store.cohortCalls != 1 {
		t.Fatalf("admin fleet = (%+v, %d, %v)", view, status, err)
	}
	rec = httptest.NewRecorder()
	WritePage(rec, status, Page{
		Title:     "Fleet",
		Section:   "fleet",
		Subject:   "admin@test",
		Role:      "admin",
		CSRFToken: "csrf-1",
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		Fleet:     view,
	})
	body = rec.Body.String()
	for _, want := range []string{
		"component:storage:PM9A3",
		`"DuplicateReportCount":2`,
		"/console/audit-manifests/man:a1",
		"/console/devices/device:a/lifecycle",
		"batch:1",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("admin fleet HTML missing %q", want)
		}
	}

	// Empty group renders explicit empty-group marker.
	view, status, err = Fleet(context.Background(), store, url.Values{"scope": {"group"}, "group_id": {"group:empty"}}, false, now)
	if err != nil || status != http.StatusOK || !view.EmptyGroup {
		t.Fatalf("empty group = (%+v, %d, %v)", view, status, err)
	}

	// Wrong deployment_id returns 403 denied view.
	view, status, _ = Fleet(context.Background(), store, url.Values{"deployment_id": {"deployment:other"}}, false, now)
	if status != http.StatusForbidden || view.State != "denied" {
		t.Fatalf("wrong deployment = (%s, %d)", view.State, status)
	}

	// Invalid queries fail cleanly with 400.
	for _, q := range []url.Values{
		{"scope": {"group"}},
		{"scope": {"bogus"}},
		{"window_days": {"999"}},
		{"extra": {"1"}},
	} {
		view, status, _ = Fleet(context.Background(), store, q, false, now)
		if status != http.StatusBadRequest || view.State != "invalid" {
			t.Fatalf("query %v = (%s, %d), want 400 invalid", q, view.State, status)
		}
	}

	// Store outage fails closed with 503.
	store.failDevices = errors.New("db down")
	view, status, err = Fleet(context.Background(), store, url.Values{}, false, now)
	if err == nil || status != http.StatusServiceUnavailable || view.State != "error" {
		t.Fatalf("outage = (%s, %d, %v)", view.State, status, err)
	}
}

func TestDeviceInventoryDetailHierarchyAndLinks(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	reader := fakeInventoryDeviceReader{
		state: contracts.DeviceStateV1{DeviceID: "device:inv-1", SigningKeyID: "ed25519:" + strings.Repeat("aa", 32), EnrolledAt: now.Add(-time.Hour)},
		found: true,
		rev: contracts.InventoryRecordV1{
			Revision:   3,
			ObservedAt: now.Add(-10 * time.Minute),
			Inventory: contracts.InventoryV2{
				GroupID:          "group:west",
				NetworkSegmentID: "seg:rack-1",
				Components: []contracts.ComponentV2{
					{ID: "storage:disk-0", Type: "storage", Model: "PM9A3"},
					{ID: "gpu:0", Type: "gpu"},
					{ID: "storage:disk-1", Type: "storage", Manufacturer: "Samsung", Model: "MZ-V8P1T0"},
					{ID: "storage:disk-2", Type: "storage", Manufacturer: "Samsung", Model: "SSD 980 PRO 1TB"},
					{ID: "storage:disk-3", Type: "storage", Manufacturer: "Samsung", Model: "SSD 980 PRO 1TB", PartNumber: "MZ-V8P1T0B/AM"},
					{ID: "memory:dimm-0", Type: "memory", Manufacturer: "Kingston", PartNumber: "KVR32S22S8/16"},
					{ID: "battery:0", Type: "battery", Manufacturer: "LG", Model: "LG-BAT-100", PartNumber: "X"},
				},
				Manufacturer: "dell", Model: "latitude 7440", ManufactureYear: 2023,
			},
		},
	}
	view, status, err := EnrolledDevices(context.Background(), reader, url.Values{}, "device:inv-1", now)
	if err != nil || status != http.StatusOK || view.Detail == nil || !view.Detail.InventoryAware || view.Detail.MissingModelCount != 2 {
		t.Fatalf("device detail inventory = (%+v, %d, %v)", view.Detail, status, err)
	}
	if d := view.Detail; d.Manufacturer != "dell" || d.HardwareModel != "latitude 7440" || d.ManufactureYear != 2023 ||
		d.InsightsURL != "/console/insights?group_by=model_year&manufacturer=dell&model=latitude+7440" {
		t.Fatalf("device detail hardware = %+v", d)
	}
	rec := httptest.NewRecorder()
	WritePage(rec, status, Page{Title: "device:inv-1", Section: "devices", Subject: "viewer@test", Role: "viewer", Inventory: view})
	body := rec.Body.String()
	for i, want := range []string{"no_manufacturer", "no_model", "", "model_not_part_number", "", "", "model_not_part_number"} {
		if got := view.Detail.Components[i].PriceReason; got != want {
			t.Fatalf("component %d price reason = %q, want %q", i, got, want)
		}
	}
	for _, want := range []string{"group:west", "seg:rack-1", `"missing_model":true`, `/console/fleet?scope=device\u0026device_id=device%3Ainv-1`} {
		if !strings.Contains(body, want) {
			t.Fatalf("device detail HTML missing %q", want)
		}
	}
}
