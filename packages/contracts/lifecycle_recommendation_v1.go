package contracts

import (
	"fmt"
	"math"
	"sort"
	"time"
)

const (
	// LifecycleRecommendationRequestV1Version versions LifecycleRecommendationRequestV1.
	LifecycleRecommendationRequestV1Version = "device-audit.lifecycle-recommendation-request.v1"
	// LifecycleRecommendationV1Version versions LifecycleRecommendationV1.
	LifecycleRecommendationV1Version = "device-audit.lifecycle-recommendation.v1"
	// LifecyclePolicyV1 is the only supported deterministic recommendation policy.
	LifecyclePolicyV1 = "lifecycle-policy.v1"
	// LifecycleRecommendationMaxDiagnosticsV1 bounds the diagnostic results one request may cite.
	LifecycleRecommendationMaxDiagnosticsV1 = 8
)

// LifecycleRecommendationRejection is a stable refusal code. A refusal is
// returned instead of a recommendation; it never degrades into a guess.
type LifecycleRecommendationRejection string

func (r LifecycleRecommendationRejection) Error() string { return string(r) }

const (
	LifecycleRejectionInvalidRequest LifecycleRecommendationRejection = "invalid_request"
	// InvalidInputs: a cost or age is negative or not finite, or the currency is malformed.
	LifecycleRejectionInvalidInputs LifecycleRecommendationRejection = "invalid_cost_age_inputs"
	// EvidenceKind: a cited evidence record is not of the kind its slot requires.
	LifecycleRejectionEvidenceKind LifecycleRecommendationRejection = "evidence_kind_mismatch"
	// EvidenceInvalid: a cited record's stored bytes do not parse as its declared schema.
	LifecycleRejectionEvidenceInvalid LifecycleRecommendationRejection = "evidence_invalid"
)

// Rationale codes. Blocking codes force insufficient_evidence.
const (
	RationaleTelemetryMissing        = "telemetry_evidence_missing"
	RationalePredictionMissing       = "prediction_evidence_missing"
	RationaleTelemetryIncompatible   = "telemetry_schema_incompatible"
	RationalePredictionStale         = "prediction_stale"
	RationalePredictionUnbound       = "prediction_not_bound_to_telemetry"
	RationalePredictionUnknown       = "prediction_health_unknown"
	RationaleCostAgeMissing          = "cost_age_inputs_missing"
	RationaleCorroborationMissing    = "diagnostic_corroboration_missing"
	RationaleDiagnosticInconclusive  = "diagnostic_inconclusive"
	RationaleDiagnosticCorroborates  = "diagnostic_completed"
	RationaleLowFailureRisk          = "low_failure_risk"
	RationaleElevatedFailureRisk     = "elevated_failure_risk"
	RationaleServiceAgeExceeded      = "service_age_exceeded"
	RationaleRepairUneconomic        = "repair_uneconomic"
	RationaleUpgradeAddressesFault   = "upgrade_addresses_forecast_component"
	RationaleRepairEconomic          = "repair_economic"
	RationaleSustainabilityNotAssess = "sustainability_not_assessed"
	RationaleLongevityNotAssessed    = "longevity_not_assessed"
)

var lifecycleBlockingRationale = map[string]bool{
	RationaleTelemetryMissing: true, RationalePredictionMissing: true, RationaleTelemetryIncompatible: true,
	RationalePredictionStale: true, RationalePredictionUnbound: true, RationalePredictionUnknown: true,
	RationaleCostAgeMissing: true, RationaleCorroborationMissing: true,
}

var lifecycleKnownRationale = map[string]bool{
	RationaleDiagnosticInconclusive: true, RationaleDiagnosticCorroborates: true, RationaleLowFailureRisk: true,
	RationaleElevatedFailureRisk: true, RationaleServiceAgeExceeded: true, RationaleRepairUneconomic: true,
	RationaleUpgradeAddressesFault: true, RationaleRepairEconomic: true, RationaleSustainabilityNotAssess: true,
	RationaleLongevityNotAssessed: true,
}

// IsBlockingLifecycleRationale reports whether a rationale code forces insufficient_evidence.
func IsBlockingLifecycleRationale(code string) bool { return lifecycleBlockingRationale[code] }

// LifecycleRecommendationRequestV1 asks the controller for a recommendation
// for one device, from audit evidence it already stores. The caller names
// evidence records by ID and never supplies their bytes. A null telemetry or
// prediction ID is allowed and produces insufficient_evidence.
type LifecycleRecommendationRequestV1 struct {
	SchemaVersion         string          `json:"schema_version"`
	PolicyVersion         string          `json:"policy_version"`
	BatchID               string          `json:"batch_id"`
	DeviceID              string          `json:"device_id"`
	Inputs                CostAgeInputsV2 `json:"inputs"`
	TelemetryEvidenceID   *string         `json:"telemetry_evidence_id"`
	PredictionEvidenceID  *string         `json:"prediction_evidence_id"`
	DiagnosticEvidenceIDs []string        `json:"diagnostic_evidence_ids"`
}

func (r *LifecycleRecommendationRequestV1) UnmarshalJSON(data []byte) error {
	type alias LifecycleRecommendationRequestV1
	var decoded alias
	if err := decodeLifecycleObject(data, &decoded, []string{"telemetry_evidence_id", "prediction_evidence_id"},
		"schema_version", "policy_version", "batch_id", "device_id", "inputs", "telemetry_evidence_id", "prediction_evidence_id", "diagnostic_evidence_ids"); err != nil {
		return err
	}
	*r = LifecycleRecommendationRequestV1(decoded)
	return nil
}

// Validate checks shape and the cost/age inputs. Invalid inputs are refused
// with LifecycleRejectionInvalidInputs; they are never treated as missing.
func (r LifecycleRecommendationRequestV1) Validate() error {
	if r.SchemaVersion != LifecycleRecommendationRequestV1Version || r.PolicyVersion != LifecyclePolicyV1 ||
		!opaqueIDPattern.MatchString(r.BatchID) || !opaqueIDPattern.MatchString(r.DeviceID) {
		return LifecycleRejectionInvalidRequest
	}
	if r.DiagnosticEvidenceIDs == nil || len(r.DiagnosticEvidenceIDs) > LifecycleRecommendationMaxDiagnosticsV1 {
		return LifecycleRejectionInvalidRequest
	}
	seen := map[string]bool{}
	ids := append([]string{}, r.DiagnosticEvidenceIDs...)
	for _, id := range []*string{r.TelemetryEvidenceID, r.PredictionEvidenceID} {
		if id != nil {
			ids = append(ids, *id)
		}
	}
	for _, id := range ids {
		if !opaqueIDPattern.MatchString(id) || seen[id] {
			return LifecycleRejectionInvalidRequest
		}
		seen[id] = true
	}
	if !lifecycleCurrencyPattern.MatchString(r.Inputs.Currency) {
		return LifecycleRejectionInvalidInputs
	}
	for _, value := range []*float64{r.Inputs.AgeMonths, r.Inputs.RepairCostMajor, r.Inputs.UpgradeCostMajor, r.Inputs.ReplacementCostMajor} {
		if !lifecycleNumber(value, 0, math.MaxFloat64) {
			return LifecycleRejectionInvalidInputs
		}
	}
	return nil
}

// LifecycleRationaleV1 is one deterministic reason, citing the evidence records it rests on.
type LifecycleRationaleV1 struct {
	Code        string   `json:"code"`
	EvidenceIDs []string `json:"evidence_ids"`
}

// LifecycleEvidenceCitationV1 identifies one stored audit evidence record by digest.
type LifecycleEvidenceCitationV1 struct {
	EvidenceID    string              `json:"evidence_id"`
	Kind          AuditEvidenceKindV1 `json:"kind"`
	SchemaVersion string              `json:"schema_version"`
	SHA256        string              `json:"sha256"`
}

// LifecycleRecommendationV1 is a single-device lifecycle v2 recommendation
// with its rationale and the digests of every evidence record it used.
type LifecycleRecommendationV1 struct {
	SchemaVersion  string                        `json:"schema_version"`
	PolicyVersion  string                        `json:"policy_version"`
	DeploymentID   string                        `json:"deployment_id"`
	DeviceID       string                        `json:"device_id"`
	GeneratedAt    time.Time                     `json:"generated_at"`
	Recommendation BatchRecommendationV2         `json:"recommendation"`
	Rationale      []LifecycleRationaleV1        `json:"rationale"`
	Evidence       []LifecycleEvidenceCitationV1 `json:"evidence"`
}

// Validate checks the embedded lifecycle v2 recommendation and that its
// action agrees with its rationale: any blocking reason forces
// insufficient_evidence, and every action cites known evidence.
func (v LifecycleRecommendationV1) Validate() error {
	if v.SchemaVersion != LifecycleRecommendationV1Version || v.PolicyVersion != LifecyclePolicyV1 || !opaqueIDPattern.MatchString(v.DeviceID) || v.GeneratedAt.IsZero() {
		return fmt.Errorf("invalid lifecycle recommendation version, policy, device or time")
	}
	r := v.Recommendation
	if !opaqueIDPattern.MatchString(r.BatchID) || r.AffectedDeviceCount != 1 {
		return fmt.Errorf("a device recommendation is a batch of exactly one device")
	}
	cited := map[string]LifecycleEvidenceCitationV1{}
	for _, c := range v.Evidence {
		if !opaqueIDPattern.MatchString(c.EvidenceID) || !sha256Pattern.MatchString(c.SHA256) || cited[c.EvidenceID].EvidenceID != "" {
			return fmt.Errorf("evidence citations need unique IDs and SHA-256 digests")
		}
		switch c.Kind {
		case AuditEvidenceTelemetry, AuditEvidencePrediction, AuditEvidenceDiagnostic:
		default:
			return fmt.Errorf("invalid evidence citation kind")
		}
		cited[c.EvidenceID] = c
	}
	digestOf := func(kind AuditEvidenceKindV1) *string {
		for _, c := range v.Evidence {
			if c.Kind == kind {
				digest := c.SHA256
				return &digest
			}
		}
		return nil
	}
	// A digest may be withheld (an incompatible record is cited but not bound), never invented.
	if (r.Evidence.TelemetryDigest != nil && !equalDigest(r.Evidence.TelemetryDigest, digestOf(AuditEvidenceTelemetry))) ||
		(r.Evidence.PredictionDigest != nil && !equalDigest(r.Evidence.PredictionDigest, digestOf(AuditEvidencePrediction))) {
		return fmt.Errorf("recommendation digests must match the cited telemetry and prediction")
	}
	if err := r.validate(len(v.Evidence) > 0); err != nil {
		return err
	}
	if len(v.Rationale) == 0 {
		return fmt.Errorf("a recommendation requires rationale")
	}
	blocked := false
	for _, reason := range v.Rationale {
		if !lifecycleBlockingRationale[reason.Code] && !lifecycleKnownRationale[reason.Code] {
			return fmt.Errorf("unknown rationale code %q", reason.Code)
		}
		blocked = blocked || lifecycleBlockingRationale[reason.Code]
		if reason.EvidenceIDs == nil || !sort.StringsAreSorted(reason.EvidenceIDs) {
			return fmt.Errorf("rationale evidence IDs are a sorted array")
		}
		for _, id := range reason.EvidenceIDs {
			if cited[id].EvidenceID == "" {
				return fmt.Errorf("rationale cites evidence %q that is not listed", id)
			}
		}
	}
	if blocked != (r.Action == "insufficient_evidence") {
		return fmt.Errorf("insufficient_evidence is required exactly when a blocking reason is present")
	}
	return nil
}

func equalDigest(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
