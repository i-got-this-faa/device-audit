package lifecycle

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// LIF02 #121: hand-calculated cases for device-sustainability.v1 against the
// synthetic factor fixture. Every expected number below is worked by hand
// from the fixture and the formulas in sustainability-v1.md.

var assessedAt = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func loadSyntheticFactors(t *testing.T) *FactorSet {
	t.Helper()
	data, err := os.ReadFile("../contracts/fixtures/sustainability/factors-synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	set, err := LoadFactorSet(data)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func ptr[T any](v T) *T { return &v }

func sustainabilityRequest(action string) contracts.SustainabilityAssessmentRequestV1 {
	return contracts.SustainabilityAssessmentRequestV1{SchemaVersion: contracts.SustainabilityAssessmentRequestV1Version,
		MethodologyVersion: contracts.SustainabilityMethodologyV1, DeviceID: "device:a", Action: action, DeviceClass: "laptop",
		PartCategory: ptr("storage"), GridRegion: "test", HorizonMonths: ptr(24.0),
		CurrentEnergyKWhPerYear: ptr(50.0), ReplacementEnergyKWhPerYear: ptr(40.0)}
}

func interval(low, point, high float64) contracts.SustainabilityIntervalV1 {
	return contracts.SustainabilityIntervalV1{Low: low, Point: point, High: high}
}

func requireInterval(t *testing.T, name string, got *contracts.SustainabilityIntervalV1, want contracts.SustainabilityIntervalV1) {
	t.Helper()
	near := func(a, e float64) bool {
		return math.Abs(a-e) <= contracts.SustainabilityToleranceV1*math.Max(1, math.Abs(e))
	}
	if got == nil || !near(got.Low, want.Low) || !near(got.Point, want.Point) || !near(got.High, want.High) {
		t.Fatalf("%s = %+v, want %+v", name, got, want)
	}
}

func TestSustainabilityHandCalculatedCases(t *testing.T) {
	factors := loadSyntheticFactors(t)
	// Baseline (replace now), H = 2 years, replacement 40 kWh/year:
	//   carbon point 250 + 2*40*0.4 = 282, low 200 + 80*0.3 = 224, high 320 + 80*0.5 = 360
	//   e-waste 1.8 / 2.0 / 2.3
	baseline := contracts.SustainabilityScenarioV1{CarbonKGCO2e: interval(224, 282, 360), EWasteKG: interval(1.8, 2.0, 2.3)}
	for _, test := range []struct {
		action                string
		scenario              contracts.SustainabilityScenarioV1
		carbon, ewaste, score contracts.SustainabilityIntervalV1
		used                  int
	}{
		// Repair storage, current 50 kWh/year: carbon 10 + 2*50*0.4 = 50, low 8 + 100*0.3 = 38, high 14 + 100*0.5 = 64.
		// Avoided carbon 282-50 = 232, low 224-64 = 160, high 360-38 = 322. E-waste 2.0-0.06 = 1.94, 1.8-0.08 = 1.72, 2.3-0.05 = 2.25.
		// Score 232/282, 160/224, 322/360 as percentages.
		{"repair", contracts.SustainabilityScenarioV1{CarbonKGCO2e: interval(38, 50, 64), EWasteKG: interval(0.05, 0.06, 0.08)},
			interval(160, 232, 322), interval(1.72, 1.94, 2.25), interval(160.0/224*100, 232.0/282*100, 322.0/360*100), 5},
		{"upgrade", contracts.SustainabilityScenarioV1{CarbonKGCO2e: interval(38, 50, 64), EWasteKG: interval(0.05, 0.06, 0.08)},
			interval(160, 232, 322), interval(1.72, 1.94, 2.25), interval(160.0/224*100, 232.0/282*100, 322.0/360*100), 5},
		// Retain: carbon 100*0.4 = 40, 30, 50; no e-waste. Avoided 242, 224-50 = 174, 360-30 = 330.
		{"retain", contracts.SustainabilityScenarioV1{CarbonKGCO2e: interval(30, 40, 50)},
			interval(174, 242, 330), interval(1.8, 2.0, 2.3), interval(174.0/224*100, 242.0/282*100, 330.0/360*100), 3},
		// Replace is the baseline: nothing is avoided.
		{"replace", baseline, interval(0, 0, 0), interval(0, 0, 0), interval(0, 0, 0), 3},
	} {
		t.Run(test.action, func(t *testing.T) {
			got, err := AssessSustainability(factors, sustainabilityRequest(test.action), assessedAt)
			if err != nil || got.Status != "complete" || len(got.Reasons) != 0 || len(got.FactorsUsed) != test.used ||
				*got.FactorSetVersion != "synthetic-test.v1" || *got.FactorSetSHA256 != factors.SHA256 {
				t.Fatalf("assessment = %+v err=%v", got, err)
			}
			requireInterval(t, "baseline carbon", &got.Baseline.CarbonKGCO2e, baseline.CarbonKGCO2e)
			requireInterval(t, "baseline e-waste", &got.Baseline.EWasteKG, baseline.EWasteKG)
			requireInterval(t, "scenario carbon", &got.Scenario.CarbonKGCO2e, test.scenario.CarbonKGCO2e)
			requireInterval(t, "scenario e-waste", &got.Scenario.EWasteKG, test.scenario.EWasteKG)
			requireInterval(t, "carbon avoided", got.CarbonAvoidedKGCO2e, test.carbon)
			requireInterval(t, "e-waste avoided", got.EWasteAvoidedKG, test.ewaste)
			requireInterval(t, "score", got.ScorePercent, test.score)

			// The lifecycle v2 projection carries the point estimates and passes carbon-reduction.v1.
			projected := got.LifecycleV2()
			if projected.Status != "complete" || math.Abs(*projected.CarbonAvoidedKGCO2e-test.carbon.Point) > 1e-9 {
				t.Fatalf("projection = %+v", projected)
			}
			if err := projectedRecommendation(projected).validate(); err != nil {
				t.Fatalf("projection fails lifecycle v2: %v", err)
			}
			// The output survives a JSON round trip through the strict request decoder.
			raw, _ := json.Marshal(got.Request)
			var back contracts.SustainabilityAssessmentRequestV1
			if err := json.Unmarshal(raw, &back); err != nil || back.Validate() != nil {
				t.Fatalf("request round trip: %v", err)
			}
		})
	}
}

type projectedRecommendation contracts.SustainabilityV2

// validate checks a projection the way a lifecycle v2 report would, inside a
// complete single-device recommendation.
func (p projectedRecommendation) validate() error {
	digest := strings.Repeat("ab", 32)
	start := assessedAt.Add(-48 * time.Hour)
	report := contracts.LifecycleV2{SchemaVersion: contracts.LifecycleV2Version, GeneratedAt: assessedAt,
		Provenance: contracts.LifecycleProvenanceV2{CohortID: "cohort:a", CohortSize: 1, BaselineWindowStart: start, BaselineWindowEnd: start.Add(24 * time.Hour),
			WindowStart: start.Add(24 * time.Hour), WindowEnd: assessedAt, EvidenceDigest: &digest},
		Recommendations: []contracts.BatchRecommendationV2{{BatchID: "batch:a", AffectedDeviceCount: 1, Action: "repair",
			Evidence: contracts.RecommendationEvidenceV2{TelemetrySchemaVersion: contracts.TelemetryV2Version, PredictionSchemaVersion: contracts.PredictionV2Version,
				TelemetryDigest: &digest, PredictionDigest: &digest},
			Inputs:         contracts.CostAgeInputsV2{AgeMonths: ptr(30.0), Currency: "EUR", RepairCostMajor: ptr(80.0), UpgradeCostMajor: ptr(90.0), ReplacementCostMajor: ptr(900.0)},
			Sustainability: contracts.SustainabilityV2(p), Longevity: contracts.LongevityV2{Status: "insufficient_evidence"}}},
		ComponentTrends: []contracts.ComponentTrendV2{}}
	return report.Validate()
}

func TestSustainabilityMissingFactorsAndMethodologyYieldInsufficientEvidence(t *testing.T) {
	factors := loadSyntheticFactors(t)
	other := *factors
	other.Set.MethodologyVersion = "device-sustainability.v2"
	for _, test := range []struct {
		name    string
		factors *FactorSet
		edit    func(*contracts.SustainabilityAssessmentRequestV1)
		reasons []string
	}{
		{"no factor set", nil, func(*contracts.SustainabilityAssessmentRequestV1) {}, []string{"factor_set_missing"}},
		{"request methodology", factors, func(r *contracts.SustainabilityAssessmentRequestV1) {
			r.MethodologyVersion = "device-sustainability.v2"
		}, []string{"methodology_incompatible"}},
		{"factor set methodology", &other, func(*contracts.SustainabilityAssessmentRequestV1) {}, []string{"methodology_incompatible"}},
		{"unknown device class", factors, func(r *contracts.SustainabilityAssessmentRequestV1) { r.DeviceClass = "desktop" },
			[]string{"factor_missing:device_embodied_carbon/device:desktop", "factor_missing:device_mass/device:desktop"}},
		{"unknown part", factors, func(r *contracts.SustainabilityAssessmentRequestV1) { r.PartCategory = ptr("battery") },
			[]string{"factor_missing:part_embodied_carbon/part:battery", "factor_missing:part_mass/part:battery"}},
		{"unknown grid", factors, func(r *contracts.SustainabilityAssessmentRequestV1) { r.GridRegion = "elsewhere" }, []string{"factor_missing:grid_carbon_intensity/grid:elsewhere"}},
		{"no part category", factors, func(r *contracts.SustainabilityAssessmentRequestV1) { r.PartCategory = nil }, []string{"part_category_missing"}},
		{"no horizon", factors, func(r *contracts.SustainabilityAssessmentRequestV1) { r.HorizonMonths = nil }, []string{"horizon_missing"}},
		{"no current energy", factors, func(r *contracts.SustainabilityAssessmentRequestV1) { r.CurrentEnergyKWhPerYear = nil }, []string{"energy_missing"}},
		{"no replacement energy", factors, func(r *contracts.SustainabilityAssessmentRequestV1) { r.ReplacementEnergyKWhPerYear = nil }, []string{"energy_missing"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := sustainabilityRequest("repair")
			test.edit(&request)
			got, err := AssessSustainability(test.factors, request, assessedAt)
			if err != nil || got.Status != "insufficient_evidence" || strings.Join(got.Reasons, ",") != strings.Join(test.reasons, ",") ||
				got.Baseline != nil || got.Scenario != nil || got.CarbonAvoidedKGCO2e != nil || got.EWasteAvoidedKG != nil || got.ScorePercent != nil {
				t.Fatalf("assessment = %+v err=%v", got, err)
			}
			if projected := got.LifecycleV2(); projected.Status != "insufficient_evidence" || projected.ScorePercent != nil || projected.CarbonAvoidedKGCO2e != nil {
				t.Fatalf("projection invented savings: %+v", projected)
			}
		})
	}
	// Replacement needs no current energy, and retention needs no part.
	request := sustainabilityRequest("replace")
	request.CurrentEnergyKWhPerYear, request.PartCategory = nil, nil
	if got, err := AssessSustainability(factors, request, assessedAt); err != nil || got.Status != "complete" {
		t.Fatalf("replace without current energy: %+v %v", got, err)
	}
	request = sustainabilityRequest("retain")
	request.PartCategory = ptr("battery")
	if got, err := AssessSustainability(factors, request, assessedAt); err != nil || got.Status != "complete" {
		t.Fatalf("retain ignores part: %+v %v", got, err)
	}

	// A zero baseline carbon cannot give a score.
	zero := strings.NewReplacer(`"low": 200, "point": 250, "high": 320`, `"low": 0, "point": 0, "high": 0`,
		`"low": 0.3, "point": 0.4, "high": 0.5`, `"low": 0, "point": 0, "high": 0`)
	data, _ := os.ReadFile("../contracts/fixtures/sustainability/factors-synthetic.json")
	zeroSet, err := LoadFactorSet([]byte(zero.Replace(string(data))))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := AssessSustainability(zeroSet, sustainabilityRequest("retain"), assessedAt); err != nil || got.Status != "insufficient_evidence" ||
		got.Reasons[0] != contracts.SustainabilityReasonBaselineCarbonAbsent {
		t.Fatalf("zero baseline: %+v %v", got, err)
	}
}

func TestSustainabilityRefusesMalformedInputsAndFactorSets(t *testing.T) {
	factors := loadSyntheticFactors(t)
	for name, edit := range map[string]func(*contracts.SustainabilityAssessmentRequestV1){
		"negative energy": func(r *contracts.SustainabilityAssessmentRequestV1) { r.CurrentEnergyKWhPerYear = ptr(-1.0) },
		"zero horizon":    func(r *contracts.SustainabilityAssessmentRequestV1) { r.HorizonMonths = ptr(0.0) },
		"nan horizon":     func(r *contracts.SustainabilityAssessmentRequestV1) { r.HorizonMonths = ptr(math.NaN()) },
		"unknown action":  func(r *contracts.SustainabilityAssessmentRequestV1) { r.Action = "recycle" },
		"bad class":       func(r *contracts.SustainabilityAssessmentRequestV1) { r.DeviceClass = "Laptop!" },
		"bad schema":      func(r *contracts.SustainabilityAssessmentRequestV1) { r.SchemaVersion = "v0" },
	} {
		request := sustainabilityRequest("repair")
		edit(&request)
		if _, err := AssessSustainability(factors, request, assessedAt); !errors.Is(err, contracts.SustainabilityRejectionInvalidRequest) {
			t.Fatalf("%s: err=%v", name, err)
		}
	}

	data, err := os.ReadFile("../contracts/fixtures/sustainability/factors-synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	fixture := string(data)
	for name, mutated := range map[string]string{
		"wrong unit":      strings.Replace(fixture, `"unit": "kg_per_unit"`, `"unit": "g_per_unit"`, 1),
		"unordered range": strings.Replace(fixture, `"low": 200, "point": 250`, `"low": 260, "point": 250`, 1),
		"negative factor": strings.Replace(fixture, `"low": 8,`, `"low": -8,`, 1),
		"missing source":  strings.Replace(fixture, `"source": "synthetic test value; not a published factor"}`, `"source": ""}`, 1),
		"unknown kind":    strings.Replace(fixture, `"kind": "part_mass"`, `"kind": "part_volume"`, 1),
		"wrong subject":   strings.Replace(fixture, `"subject": "part:storage", "unit": "kg_per_unit"`, `"subject": "device:storage", "unit": "kg_per_unit"`, 1),
		"duplicate":       strings.Replace(fixture, `"factors": [`, `"factors": [{"kind": "grid_carbon_intensity", "subject": "grid:test", "unit": "kg_co2e_per_kwh", "value": {"low": 1, "point": 1, "high": 1}, "source": "second copy of the grid factor"},`, 1),
		"unknown field":   strings.Replace(fixture, `"factor_set_version"`, `"extra": 1, "factor_set_version"`, 1),
		"null value":      strings.Replace(fixture, `"low": 0.3`, `"low": null`, 1),
		"trailing data":   fixture + "{}",
		"wrong schema":    strings.Replace(fixture, "sustainability-factors.v1", "sustainability-factors.v0", 1),
	} {
		if mutated == fixture {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if _, err := LoadFactorSet([]byte(mutated)); !errors.Is(err, contracts.SustainabilityRejectionInvalidFactorSet) {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
}

func TestSustainabilityAssessmentValidateRejectsInventedOutputs(t *testing.T) {
	factors := loadSyntheticFactors(t)
	good, err := AssessSustainability(factors, sustainabilityRequest("repair"), assessedAt)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*contracts.SustainabilityAssessmentV1){
		"inflated savings": func(a *contracts.SustainabilityAssessmentV1) {
			c := *a.CarbonAvoidedKGCO2e
			c.Point += 10
			a.CarbonAvoidedKGCO2e = &c
		},
		"score without carbon": func(a *contracts.SustainabilityAssessmentV1) { s := *a.ScorePercent; s.High = 99; a.ScorePercent = &s },
		"insufficient with outputs": func(a *contracts.SustainabilityAssessmentV1) {
			a.Status, a.Reasons = "insufficient_evidence", []string{"factor_set_missing"}
		},
		"complete without factors": func(a *contracts.SustainabilityAssessmentV1) { a.FactorSetSHA256, a.FactorSetVersion = nil, nil },
		"unordered interval":       func(a *contracts.SustainabilityAssessmentV1) { b := *a.Baseline; b.EWasteKG.Low = 9; a.Baseline = &b },
		"other methodology":        func(a *contracts.SustainabilityAssessmentV1) { a.MethodologyVersion = "device-sustainability.v2" },
	} {
		bad := good
		edit(&bad)
		if bad.Validate() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
