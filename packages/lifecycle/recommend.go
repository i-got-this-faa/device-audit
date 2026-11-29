package lifecycle

import (
	"errors"
	"sort"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// Provisional lifecycle-policy.v1 thresholds. They are review choices, not
// calibrated or validated economics.
const (
	// RetainBelowProbability: a known-health prediction below this risk retains the device.
	RetainBelowProbability = 0.2
	// ServiceAgeLimitMonths: a device at risk at or beyond this age is replaced.
	ServiceAgeLimitMonths = 60.0
	// RepairUneconomicRatio: an at-risk device whose repair costs at least this
	// share of a replacement is replaced.
	RepairUneconomicRatio = 0.5
)

// upgradeableCategories are forecast components a part upgrade can address.
var upgradeableCategories = map[string]bool{"memory": true, "storage": true, "battery": true}

// TelemetryEvidence is one stored, device-signed telemetry envelope.
type TelemetryEvidence struct {
	EvidenceID           string
	SHA256               string
	PayloadSchemaVersion string
	PayloadSHA256        string
}

// PredictionEvidence is one stored prediction v2 payload. The caller has
// decoded and validated it.
type PredictionEvidence struct {
	EvidenceID string
	SHA256     string
	Prediction contracts.PredictionV2
}

// DiagnosticEvidence is one stored, device-signed diagnostic result.
type DiagnosticEvidence struct {
	EvidenceID string
	SHA256     string
	State      string
}

// Input is everything one deterministic recommendation may use. The
// evaluator never reads a clock, store or network; Now is the evaluation time.
type Input struct {
	DeploymentID string
	Request      contracts.LifecycleRecommendationRequestV1
	Telemetry    *TelemetryEvidence
	Prediction   *PredictionEvidence
	Diagnostics  []DiagnosticEvidence
	Now          time.Time
}

// Recommend applies lifecycle-policy.v1. The same input always yields the
// same action and rationale. Missing, stale, unbound or unknown evidence and
// missing cost/age inputs yield insufficient_evidence; invalid inputs are
// refused. Sustainability and longevity are never estimated: no carbon
// factors or calibrated remaining-life model exist, so both stay
// insufficient_evidence with null quantities.
func Recommend(in Input) (contracts.LifecycleRecommendationV1, error) {
	if err := in.Request.Validate(); err != nil {
		return contracts.LifecycleRecommendationV1{}, err
	}
	if in.Now.IsZero() || len(in.Diagnostics) != len(in.Request.DiagnosticEvidenceIDs) {
		return contracts.LifecycleRecommendationV1{}, errors.New("lifecycle: evaluation time and every cited diagnostic are required")
	}
	now := in.Now.UTC()
	req := in.Request
	out := contracts.LifecycleRecommendationV1{
		SchemaVersion: contracts.LifecycleRecommendationV1Version, PolicyVersion: contracts.LifecyclePolicyV1,
		DeploymentID: in.DeploymentID, DeviceID: req.DeviceID, GeneratedAt: now,
		Evidence: []contracts.LifecycleEvidenceCitationV1{},
	}
	var reasons []contracts.LifecycleRationaleV1
	add := func(code string, ids ...string) {
		sorted := append([]string{}, ids...)
		sort.Strings(sorted)
		reasons = append(reasons, contracts.LifecycleRationaleV1{Code: code, EvidenceIDs: sorted})
	}

	evidence := contracts.RecommendationEvidenceV2{TelemetrySchemaVersion: contracts.TelemetryV2Version, PredictionSchemaVersion: contracts.PredictionV2Version}
	var telemetryID, predictionID string
	if t := in.Telemetry; t != nil {
		telemetryID = t.EvidenceID
		out.Evidence = append(out.Evidence, contracts.LifecycleEvidenceCitationV1{EvidenceID: t.EvidenceID, Kind: contracts.AuditEvidenceTelemetry, SchemaVersion: contracts.EvidenceEnvelopeV1Version, SHA256: t.SHA256})
		if t.PayloadSchemaVersion == contracts.TelemetryV2Version {
			digest := t.SHA256
			evidence.TelemetryDigest = &digest
		} else {
			add(contracts.RationaleTelemetryIncompatible, t.EvidenceID)
		}
	} else {
		add(contracts.RationaleTelemetryMissing)
	}

	var prediction *contracts.PredictionV2
	if p := in.Prediction; p != nil {
		predictionID = p.EvidenceID
		out.Evidence = append(out.Evidence, contracts.LifecycleEvidenceCitationV1{EvidenceID: p.EvidenceID, Kind: contracts.AuditEvidencePrediction, SchemaVersion: contracts.PredictionV2Version, SHA256: p.SHA256})
		digest := p.SHA256
		evidence.PredictionDigest = &digest
		prediction = &p.Prediction
		switch {
		case prediction.IsStale(now):
			add(contracts.RationalePredictionStale, p.EvidenceID)
		case prediction.Health.Status == "unknown" || prediction.Health.Probability == nil:
			add(contracts.RationalePredictionUnknown, p.EvidenceID)
		}
		if in.Telemetry != nil && prediction.Evidence.Digest != in.Telemetry.PayloadSHA256 {
			add(contracts.RationalePredictionUnbound, p.EvidenceID, in.Telemetry.EvidenceID)
		}
	} else {
		add(contracts.RationalePredictionMissing)
	}

	var completed, inconclusive []string
	for i, d := range in.Diagnostics {
		if d.EvidenceID != req.DiagnosticEvidenceIDs[i] {
			return contracts.LifecycleRecommendationV1{}, errors.New("lifecycle: diagnostics must follow the request order")
		}
		out.Evidence = append(out.Evidence, contracts.LifecycleEvidenceCitationV1{EvidenceID: d.EvidenceID, Kind: contracts.AuditEvidenceDiagnostic, SchemaVersion: contracts.DiagnosticResultV1Version, SHA256: d.SHA256})
		if d.State == "succeeded" {
			completed = append(completed, d.EvidenceID)
		} else {
			inconclusive = append(inconclusive, d.EvidenceID)
		}
	}
	if len(inconclusive) > 0 {
		add(contracts.RationaleDiagnosticInconclusive, inconclusive...)
	}

	i := req.Inputs
	if i.AgeMonths == nil || i.RepairCostMajor == nil || i.UpgradeCostMajor == nil || i.ReplacementCostMajor == nil {
		add(contracts.RationaleCostAgeMissing)
	}

	action := "insufficient_evidence"
	if !blocked(reasons) {
		risk := *prediction.Health.Probability
		evidenceIDs := []string{predictionID, telemetryID}
		if risk < RetainBelowProbability {
			action = "retain"
			add(contracts.RationaleLowFailureRisk, evidenceIDs...)
		} else {
			add(contracts.RationaleElevatedFailureRisk, evidenceIDs...)
			if len(completed) == 0 {
				// An at-risk prediction alone never yields a repair, upgrade or replacement.
				add(contracts.RationaleCorroborationMissing, predictionID)
			} else {
				add(contracts.RationaleDiagnosticCorroborates, completed...)
				action = decide(*i.AgeMonths, *i.RepairCostMajor, *i.UpgradeCostMajor, *i.ReplacementCostMajor, topCategory(prediction.Forecasts), predictionID, add)
			}
		}
	}
	add(contracts.RationaleSustainabilityNotAssess)
	add(contracts.RationaleLongevityNotAssessed)

	out.Rationale = reasons
	out.Recommendation = contracts.BatchRecommendationV2{
		BatchID: req.BatchID, AffectedDeviceCount: 1, Action: action, Evidence: evidence, Inputs: req.Inputs,
		Sustainability: contracts.SustainabilityV2{MethodologyVersion: contracts.SustainabilityMethodologyV2, Status: "insufficient_evidence"},
		Longevity:      contracts.LongevityV2{Status: "insufficient_evidence"},
	}
	if err := out.Validate(); err != nil {
		return contracts.LifecycleRecommendationV1{}, err
	}
	return out, nil
}

func decide(age, repair, upgrade, replacement float64, category, predictionID string, add func(string, ...string)) string {
	switch {
	case age >= ServiceAgeLimitMonths:
		add(contracts.RationaleServiceAgeExceeded)
		return "replace"
	case repair >= RepairUneconomicRatio*replacement:
		add(contracts.RationaleRepairUneconomic)
		return "replace"
	case upgradeableCategories[category] && upgrade <= repair:
		add(contracts.RationaleUpgradeAddressesFault, predictionID)
		return "upgrade"
	}
	add(contracts.RationaleRepairEconomic)
	return "repair"
}

// topCategory is the highest-probability forecast, ties broken by name.
func topCategory(forecasts []contracts.FaultForecastV2) string {
	best := ""
	bestProbability := -1.0
	for _, f := range forecasts {
		if f.Probability > bestProbability || (f.Probability == bestProbability && f.Category < best) {
			best, bestProbability = f.Category, f.Probability
		}
	}
	return best
}

func blocked(reasons []contracts.LifecycleRationaleV1) bool {
	for _, r := range reasons {
		if contracts.IsBlockingLifecycleRationale(r.Code) {
			return true
		}
	}
	return false
}
