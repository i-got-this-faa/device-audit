package lifecycle

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

var evalNow = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func f(v float64) *float64 { return &v }
func s(v string) *string   { return &v }

// digest is a valid lower-hex SHA-256 named by a letter.
func digest(c byte) string { return strings.Repeat(string("0123456789abcdef"[c%16]), 64) }

func prediction(status string, risk *float64, category string, expires time.Time) contracts.PredictionV2 {
	p := contracts.PredictionV2{
		SchemaVersion: contracts.PredictionV2Version, DeviceID: "device:a",
		Model:       &contracts.ModelReferenceV2{Version: "baseline.v1", SHA256: digest('m')},
		Evidence:    &contracts.EvidenceV2{Digest: digest('p'), TelemetrySchemaVersion: contracts.TelemetryV2Version},
		GeneratedAt: evalNow.Add(-time.Hour), ExpiresAt: expires,
		Health:    contracts.HealthV2{Status: status, Probability: risk, ProbabilityUnit: "probability"},
		Forecasts: []contracts.FaultForecastV2{},
	}
	if risk != nil {
		h := uint32(720)
		p.Health.HorizonHours = &h
	} else {
		p.Model = nil
		p.Health.UnknownReason = "model_unavailable"
	}
	if category != "" {
		p.Forecasts = append(p.Forecasts,
			contracts.FaultForecastV2{Category: "thermal", Probability: 0.1, ProbabilityUnit: "probability", HorizonHours: 720},
			contracts.FaultForecastV2{Category: category, Probability: 0.7, ProbabilityUnit: "probability", HorizonHours: 720})
	}
	return p
}

func completeInput() Input {
	return Input{
		DeploymentID: "deployment:test",
		Request: contracts.LifecycleRecommendationRequestV1{
			SchemaVersion: contracts.LifecycleRecommendationRequestV1Version, PolicyVersion: contracts.LifecyclePolicyV1,
			BatchID: "batch:a", DeviceID: "device:a",
			Inputs:                contracts.CostAgeInputsV2{AgeMonths: f(24), Currency: "EUR", RepairCostMajor: f(120), UpgradeCostMajor: f(90), ReplacementCostMajor: f(900)},
			TelemetryEvidenceID:   s("evidence:telemetry"),
			PredictionEvidenceID:  s("evidence:prediction"),
			DiagnosticEvidenceIDs: []string{"evidence:diagnostic"},
		},
		Telemetry:   &TelemetryEvidence{EvidenceID: "evidence:telemetry", SHA256: digest('t'), PayloadSchemaVersion: contracts.TelemetryV2Version, PayloadSHA256: digest('p')},
		Prediction:  &PredictionEvidence{EvidenceID: "evidence:prediction", SHA256: digest('r'), Prediction: prediction("degraded", f(0.6), "storage", evalNow.Add(time.Hour))},
		Diagnostics: []DiagnosticEvidence{{EvidenceID: "evidence:diagnostic", SHA256: digest('d'), State: "succeeded"}},
		Now:         evalNow,
	}
}

func codes(r contracts.LifecycleRecommendationV1) []string {
	out := []string{}
	for _, reason := range r.Rationale {
		out = append(out, reason.Code)
	}
	return out
}

func hasCode(r contracts.LifecycleRecommendationV1, code string) bool {
	for _, c := range codes(r) {
		if c == code {
			return true
		}
	}
	return false
}

func TestRecommendCompleteCasesChooseEachActionWithRationale(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*Input)
		action string
		reason string
	}{
		{"upgrade for a forecast storage fault when the part is cheaper than repair", func(*Input) {}, "upgrade", contracts.RationaleUpgradeAddressesFault},
		{"repair when the forecast component is not upgradeable", func(in *Input) {
			in.Prediction.Prediction = prediction("degraded", f(0.6), "cpu", evalNow.Add(time.Hour))
		}, "repair", contracts.RationaleRepairEconomic},
		{"repair when the upgrade costs more than the repair", func(in *Input) { in.Request.Inputs.UpgradeCostMajor = f(200) }, "repair", contracts.RationaleRepairEconomic},
		{"replace when repair costs half a replacement", func(in *Input) { in.Request.Inputs.RepairCostMajor = f(450) }, "replace", contracts.RationaleRepairUneconomic},
		{"replace at the service age limit", func(in *Input) { in.Request.Inputs.AgeMonths = f(60) }, "replace", contracts.RationaleServiceAgeExceeded},
		{"retain at low risk without diagnostics", func(in *Input) {
			in.Prediction.Prediction = prediction("healthy", f(0.05), "", evalNow.Add(time.Hour))
			in.Request.DiagnosticEvidenceIDs, in.Diagnostics = []string{}, nil
		}, "retain", contracts.RationaleLowFailureRisk},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := completeInput()
			tc.edit(&in)
			got, err := Recommend(in)
			if err != nil {
				t.Fatal(err)
			}
			r := got.Recommendation
			if r.Action != tc.action || !hasCode(got, tc.reason) || got.Validate() != nil {
				t.Fatalf("action=%s rationale=%v", r.Action, codes(got))
			}
			if *r.Evidence.TelemetryDigest != digest('t') || *r.Evidence.PredictionDigest != digest('r') || r.AffectedDeviceCount != 1 {
				t.Fatalf("evidence digests not bound: %+v", r.Evidence)
			}
			if r.Sustainability.Status != "insufficient_evidence" || r.Longevity.Status != "insufficient_evidence" || r.Longevity.RemainingMonths != nil {
				t.Fatalf("sustainability and longevity must stay unestimated: %+v %+v", r.Sustainability, r.Longevity)
			}
			// Every action cites the prediction it rests on.
			cited := false
			for _, reason := range got.Rationale {
				for _, id := range reason.EvidenceIDs {
					cited = cited || id == "evidence:prediction"
				}
			}
			if !cited {
				t.Fatalf("rationale cites no prediction: %+v", got.Rationale)
			}
			if tc.action != "retain" && !hasCode(got, contracts.RationaleDiagnosticCorroborates) {
				t.Fatalf("an action other than retain must cite completed diagnostics: %v", codes(got))
			}
			if _, err := json.Marshal(got); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRecommendIsDeterministic(t *testing.T) {
	first, err := Recommend(completeInput())
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		again, err := Recommend(completeInput())
		if err != nil || !reflect.DeepEqual(first, again) {
			t.Fatalf("recommendation changed between runs: %v", err)
		}
	}
	// Forecast order and equal probabilities never change the outcome.
	in := completeInput()
	fc := in.Prediction.Prediction.Forecasts
	in.Prediction.Prediction.Forecasts = []contracts.FaultForecastV2{fc[1], fc[0]}
	if again, err := Recommend(in); err != nil || again.Recommendation.Action != first.Recommendation.Action {
		t.Fatalf("forecast order changed the action: %v", err)
	}
	if got := topCategory([]contracts.FaultForecastV2{{Category: "storage", Probability: 0.5}, {Category: "memory", Probability: 0.5}}); got != "memory" {
		t.Fatalf("tie must break by name, got %s", got)
	}
}

func TestRecommendSparseEvidenceIsInsufficient(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*Input)
		reason string
	}{
		{"no telemetry", func(in *Input) { in.Telemetry, in.Request.TelemetryEvidenceID = nil, nil }, contracts.RationaleTelemetryMissing},
		{"no prediction", func(in *Input) { in.Prediction, in.Request.PredictionEvidenceID = nil, nil }, contracts.RationalePredictionMissing},
		{"stale prediction", func(in *Input) { in.Prediction.Prediction.ExpiresAt = evalNow }, contracts.RationalePredictionStale},
		{"unknown health", func(in *Input) {
			in.Prediction.Prediction = prediction("unknown", nil, "", evalNow.Add(time.Hour))
		}, contracts.RationalePredictionUnknown},
		{"prediction from other telemetry", func(in *Input) { in.Telemetry.PayloadSHA256 = digest('x') }, contracts.RationalePredictionUnbound},
		{"telemetry v1 payload", func(in *Input) { in.Telemetry.PayloadSchemaVersion = "device-audit.v1" }, contracts.RationaleTelemetryIncompatible},
		{"missing age", func(in *Input) { in.Request.Inputs.AgeMonths = nil }, contracts.RationaleCostAgeMissing},
		{"missing replacement cost", func(in *Input) { in.Request.Inputs.ReplacementCostMajor = nil }, contracts.RationaleCostAgeMissing},
		{"at risk with no diagnostics", func(in *Input) { in.Request.DiagnosticEvidenceIDs, in.Diagnostics = []string{}, nil }, contracts.RationaleCorroborationMissing},
		{"at risk with only failed diagnostics", func(in *Input) { in.Diagnostics[0].State = "failed" }, contracts.RationaleCorroborationMissing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := completeInput()
			// A replacement would otherwise be chosen: the guard must hold.
			in.Request.Inputs.AgeMonths = f(72)
			tc.edit(&in)
			got, err := Recommend(in)
			if err != nil {
				t.Fatal(err)
			}
			if got.Recommendation.Action != "insufficient_evidence" || !hasCode(got, tc.reason) || got.Validate() != nil {
				t.Fatalf("action=%s rationale=%v", got.Recommendation.Action, codes(got))
			}
			if hasCode(got, contracts.RationaleServiceAgeExceeded) || hasCode(got, contracts.RationaleRepairUneconomic) {
				t.Fatalf("insufficient evidence must not carry action reasons: %v", codes(got))
			}
		})
	}
	in := completeInput()
	in.Diagnostics[0].State = "expired"
	in.Prediction.Prediction = prediction("healthy", f(0.05), "", evalNow.Add(time.Hour))
	got, err := Recommend(in)
	if err != nil || got.Recommendation.Action != "retain" || !hasCode(got, contracts.RationaleDiagnosticInconclusive) {
		t.Fatalf("an inconclusive diagnostic is cited but does not block retain: %v %v", codes(got), err)
	}
}

func TestRecommendRefusesInvalidInputs(t *testing.T) {
	cases := map[string]func(*Input){
		"negative repair cost":  func(in *Input) { in.Request.Inputs.RepairCostMajor = f(-1) },
		"infinite replacement":  func(in *Input) { in.Request.Inputs.ReplacementCostMajor = f(math.Inf(1)) },
		"NaN age":               func(in *Input) { in.Request.Inputs.AgeMonths = f(math.NaN()) },
		"lowercase currency":    func(in *Input) { in.Request.Inputs.Currency = "eur" },
		"missing currency":      func(in *Input) { in.Request.Inputs.Currency = "" },
		"wrong policy":          func(in *Input) { in.Request.PolicyVersion = "lifecycle-policy.v0" },
		"duplicate evidence ID": func(in *Input) { in.Request.DiagnosticEvidenceIDs = []string{"evidence:telemetry"} },
		"too many diagnostics": func(in *Input) {
			in.Request.DiagnosticEvidenceIDs = make([]string, contracts.LifecycleRecommendationMaxDiagnosticsV1+1)
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			in := completeInput()
			edit(&in)
			if _, err := Recommend(in); err == nil {
				t.Fatal("invalid input produced a recommendation")
			}
		})
	}
	in := completeInput()
	in.Request.Inputs.RepairCostMajor = f(-1)
	if _, err := Recommend(in); !errors.Is(err, contracts.LifecycleRejectionInvalidInputs) {
		t.Fatalf("invalid costs must be refused as invalid inputs, got %v", err)
	}
	in = completeInput()
	in.Now = time.Time{}
	if _, err := Recommend(in); err == nil {
		t.Fatal("a missing clock produced a recommendation")
	}
}

func TestRecommendationContractRejectsInconsistentOutput(t *testing.T) {
	good, err := Recommend(completeInput())
	if err != nil {
		t.Fatal(err)
	}
	mutate := map[string]func(*contracts.LifecycleRecommendationV1){
		"action despite blocking reason": func(v *contracts.LifecycleRecommendationV1) {
			v.Rationale = append(v.Rationale, contracts.LifecycleRationaleV1{Code: contracts.RationalePredictionStale, EvidenceIDs: []string{}})
		},
		"insufficient without reason": func(v *contracts.LifecycleRecommendationV1) { v.Recommendation.Action = "insufficient_evidence" },
		"uncited evidence": func(v *contracts.LifecycleRecommendationV1) {
			v.Rationale[0].EvidenceIDs = []string{"evidence:other"}
		},
		"unknown code": func(v *contracts.LifecycleRecommendationV1) { v.Rationale[0].Code = "gut_feeling" },
		"digest mismatch": func(v *contracts.LifecycleRecommendationV1) {
			v.Recommendation.Evidence.PredictionDigest = s(digest('z'))
		},
		"missing rationale":     func(v *contracts.LifecycleRecommendationV1) { v.Rationale = nil },
		"multi-device batch":    func(v *contracts.LifecycleRecommendationV1) { v.Recommendation.AffectedDeviceCount = 2 },
		"null required cost":    func(v *contracts.LifecycleRecommendationV1) { v.Recommendation.Inputs.RepairCostMajor = nil },
		"estimated sustainably": func(v *contracts.LifecycleRecommendationV1) { v.Recommendation.Sustainability.ScorePercent = f(10) },
	}
	for name, edit := range mutate {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(good)
			var v contracts.LifecycleRecommendationV1
			if err := json.Unmarshal(raw, &v); err != nil {
				t.Fatal(err)
			}
			edit(&v)
			if v.Validate() == nil {
				t.Fatal("inconsistent recommendation validated")
			}
		})
	}
}

func TestRecommendationRequestDecodingIsStrict(t *testing.T) {
	valid := `{"schema_version":"device-audit.lifecycle-recommendation-request.v1","policy_version":"lifecycle-policy.v1","batch_id":"batch:a","device_id":"device:a",
		"inputs":{"age_months":null,"currency":"EUR","repair_cost_major":1,"upgrade_cost_major":null,"replacement_cost_major":3},
		"telemetry_evidence_id":null,"prediction_evidence_id":"evidence:p","diagnostic_evidence_ids":[]}`
	var request contracts.LifecycleRecommendationRequestV1
	if err := json.Unmarshal([]byte(valid), &request); err != nil || request.Validate() != nil || request.TelemetryEvidenceID != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	for name, body := range map[string]string{
		"unknown field":   strings.Replace(valid, `"batch_id"`, `"extra":1,"batch_id"`, 1),
		"missing inputs":  strings.Replace(valid, `"inputs":{"age_months":null,"currency":"EUR","repair_cost_major":1,"upgrade_cost_major":null,"replacement_cost_major":3},`, ``, 1),
		"null diagnostic": strings.Replace(valid, `"diagnostic_evidence_ids":[]`, `"diagnostic_evidence_ids":null`, 1),
		"omitted age":     strings.Replace(valid, `"age_months":null,`, ``, 1),
	} {
		var r contracts.LifecycleRecommendationRequestV1
		if err := json.Unmarshal([]byte(body), &r); err == nil {
			t.Fatalf("%s: decoded", name)
		}
	}
}
