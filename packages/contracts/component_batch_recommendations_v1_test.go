package contracts

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestComponentBatchRecommendationsRoundTripAndRejectDeviceIDs(t *testing.T) {
	start := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(48 * time.Hour)
	report := ComponentBatchRecommendationsV1{
		SchemaVersion:    ComponentBatchRecommendationsSchemaV1,
		GeneratedAt:      end,
		PolicyVersion:    ComponentBatchRecommendationsPolicyV1,
		Status:           ComponentBatchRecommendationStatusComplete,
		WindowStart:      start,
		WindowEnd:        end,
		MinCohortDevices: 2, MinSharedAffectedDevices: MinSharedFailureDevices,
		MinFailureDaysForReplacement: ComponentBatchRecommendationMinReplacementFailureDays,
		MinSampledDaysNumerator:      ComponentBatchRecommendationMinSampledDaysNumerator,
		MinSampledDaysDenominator:    ComponentBatchRecommendationMinSampledDaysDenominator,
		Recommendations: []ComponentBatchRecommendationV1{{
			BatchID: "batch:fixture", CohortID: "cohort:fixture", ComponentType: "storage", ComponentModel: "PM9A3",
			Status: ComponentBatchRecommendationStatusComplete, Action: ComponentBatchRecommendationActionMaintenance,
			AffectedDeviceCount: 2, CurrentFailureRatePercent: floatPointer(50), CurrentFailureDays: 2,
			CurrentSamplingCoverage: ComponentBatchWindowSamplingCoverageV1{
				WindowDays: 2, Devices: 2, MinimumSampledDaysPerDevice: 2, MaximumSampledDaysPerDevice: 2,
			},
			Evidence: []ComponentBatchEvidenceReferenceV1{
				{EvidenceID: "evidence:one", Window: ComponentCohortWindowCurrent, ObservedAt: start.Add(time.Hour), EvidenceSHA256: strings.Repeat("a", 64)},
				{EvidenceID: "evidence:two", Window: ComponentCohortWindowCurrent, ObservedAt: start.Add(25 * time.Hour), EvidenceSHA256: strings.Repeat("b", 64)},
			},
			Rationale: []string{"current shared failure"}, Uncertainty: []string{"provisional policy"},
		}},
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ComponentBatchRecommendationsV1
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if strings.Contains(string(encoded), "device_id") || strings.Contains(string(encoded), "device:one") {
		t.Fatalf("recommendation exposed a device identifier: %s", encoded)
	}

	withDeviceID := strings.Replace(string(encoded), `"evidence_id":"evidence:one"`, `"evidence_id":"evidence:one","device_id":"device:one"`, 1)
	if err := json.Unmarshal([]byte(withDeviceID), &decoded); err == nil {
		t.Fatal("accepted device_id in batch evidence reference")
	}
	withUnknown := strings.Replace(string(encoded), `"status":"complete"`, `"status":"complete","unknown":true`, 1)
	if err := json.Unmarshal([]byte(withUnknown), &decoded); err == nil {
		t.Fatal("accepted unknown recommendation field")
	}
}

func floatPointer(value float64) *float64 { return &value }
