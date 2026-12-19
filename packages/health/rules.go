package health

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// ML04 #35: versioned health-assignment rules combining evaluated model
// predictions with ML10 historical fault comparisons.
const (
	HealthRulesVersion = "health-rules.v1"

	HealthStatusHealthy  = "healthy"
	HealthStatusDegraded = "degraded"
	HealthStatusCritical = "critical"
	HealthStatusUnknown  = "unknown"

	UnknownReasonInsufficientEvidence = "insufficient_evidence"
	UnknownReasonModelUnavailable     = "model_unavailable"
	UnknownReasonStaleEvidence        = "stale_evidence"

	// DeterministicReasonNoHardwareProblemsBaselineBuilding is paired with
	// HealthStatusUnknown when fresh telemetry carries at least one graded
	// healthy hardware wear signal and no recurrent faults while the 7d/21d
	// fault baseline is still building. Keeping HealthStatusUnknown prevents
	// downstream consumers (lifecycle recommendations, budgets, longevity,
	// federated) from mistaking a partial baseline for fully qualified healthy.
	DeterministicReasonNoHardwareProblemsBaselineBuilding = "no_hardware_problems_baseline_building"
)

var opaqueDeviceIDPattern = regexp.MustCompile(contracts.OpaqueIDPattern)

// EvidenceSummary identifies the latest persisted telemetry sample observed at
// or before the evaluation clock.
type EvidenceSummary struct {
	Sequence               uint64
	CollectedAt            time.Time
	PayloadSHA256          string
	TelemetrySchemaVersion string
}

// FaultSummary aggregates ML10 fault comparison counts without collapsing
// unobserved windows or empty log references into a healthy claim.
type FaultSummary struct {
	TotalTypes               int
	RecurrentTypes           int
	IsolatedTypes            int
	BaselineOnlyTypes        int
	InsufficientHistoryTypes int
	CurrentReports           int
	BaselineReports          int
	DuplicateReports         int
}

// DrivePrediction records one evaluated model prediction for a specific
// physical storage device on the host.
type DrivePrediction struct {
	Drive            Drive
	FeatureVersion   string
	Model            contracts.ModelReferenceV2
	PolicyVersion    string
	PolicySHA256     string
	EvaluationSHA256 string
	Status           string
	Logit            float64
	Probability      float64
	HorizonHours     uint32
}

// AssessmentInput supplies the evaluated model(s), triggering telemetry summary,
// CT03 feature vector(s), ML10 fault comparison, and condition-rules.v1
// assessment for one device at AsOf.
type AssessmentInput struct {
	DeviceID       string
	AsOf           time.Time
	MaxEvidenceAge time.Duration
	Model          *EvaluatedModel
	// DriveModels maps feature_version (e.g. hdd-smart-7d.v1, nvme-health-7d.v1)
	// to its verified active evaluated model. Never cross-applied across versions.
	DriveModels    map[string]*EvaluatedModel
	ModelFailure   error
	LatestEvidence *EvidenceSummary
	Features       *contracts.FeatureVectorV1
	// DriveFeatures holds per-drive preprocessed vectors extracted by PreprocessDrives.
	DriveFeatures []DriveFeatures
	FaultHistory  *FaultHistory
	Condition     *ConditionAssessment
}

// FeatureProvenance summarizes the CT03 feature window evaluated for an assessment.
type FeatureProvenance struct {
	FeatureVersion string
	WindowStart    string
	WindowEnd      string
	Status         string
	FeatureCount   int
}

// Assessment is the attributable health verdict and validated PredictionV2
// produced under HealthRulesVersion. Prediction is nil only when no telemetry
// sample exists at or before AsOf (because PredictionV2 requires an evidence
// digest and never fabricates one).
//
// Health / Prediction strictly reflect the probabilistic evaluated model
// verdict (failing closed to unknown with nil probability/horizon whenever no
// evaluated model scored a complete vector). DeterministicStatus,
// DeterministicReason, FaultStatus, and Condition evaluate freshness, hardware
// wear, and classified fault recurrence independently so SSD/NVMe-only hosts
// still surface hardware wear and fault recurrence without fabricating model
// risk scores.
type Assessment struct {
	RulesVersion         string
	DeviceID             string
	AsOf                 time.Time
	Model                *contracts.ModelReferenceV2
	PolicyVersion        string
	PolicySHA256         string
	EvaluationSHA256     string
	ModelStatus          string
	RuleReason           string
	Condition            *ConditionAssessment
	FaultStatus          string
	DeterministicStatus  string
	DeterministicReason  string
	DrivePredictions     []DrivePrediction
	Features             *FeatureProvenance
	CurrentFaultWindow   *FaultWindow
	BaselineFaultWindow  *FaultWindow
	FaultObservationNote string
	FaultSummary         FaultSummary
	SignalCoverage       contracts.SignalCoverageV1
	Health               contracts.HealthV2
	Prediction           *contracts.PredictionV2
}

// AssessHealth assigns evidence-backed health under health-rules.v1:
//
//  1. Model missing, rejected, or failed evaluation/scoring -> unknown (model_unavailable, Model: nil).
//  2. Missing telemetry at or before AsOf -> unknown (insufficient_evidence, Prediction: nil).
//  3. Latest telemetry older than MaxEvidenceAge (default 1h) or ahead of AsOf -> unknown (stale_evidence).
//  4. Incomplete CT03 feature vector or insufficiently sampled current fault window -> unknown (insufficient_evidence).
//  5. Combined known verdicts (preserving the model's probability and horizon without inventing numbers):
//     - critical model -> critical
//     - degraded model + recurrent fault with increased rate -> critical
//     - degraded model otherwise -> degraded
//     - healthy model + recurrent fault -> degraded
//     - healthy model + insufficient fault baseline or insufficient_history fault -> unknown (insufficient_evidence)
//     - healthy model + isolated/baseline_only/no-report in sufficient windows -> healthy
func AssessHealth(input AssessmentInput) (Assessment, error) {
	if !opaqueDeviceIDPattern.MatchString(input.DeviceID) || input.AsOf.IsZero() || input.MaxEvidenceAge < 0 {
		return Assessment{}, errors.New("valid device_id, non-zero as_of, and non-negative max_evidence_age are required")
	}
	asOf := input.AsOf.UTC()
	maxAge := input.MaxEvidenceAge
	if maxAge == 0 {
		maxAge = MaxEvidenceAge
	}
	if err := validateAssessmentEvidence(input.LatestEvidence); err != nil {
		return Assessment{}, err
	}
	if err := validateAssessmentWindows(asOf, input.Features, input.DriveFeatures, input.FaultHistory); err != nil {
		return Assessment{}, err
	}

	out := Assessment{
		RulesVersion:        HealthRulesVersion,
		DeviceID:            input.DeviceID,
		AsOf:                asOf,
		ModelStatus:         HealthStatusUnknown,
		FaultStatus:         HealthStatusUnknown,
		DeterministicStatus: HealthStatusUnknown,
		Health: contracts.HealthV2{
			Status:          HealthStatusUnknown,
			ProbabilityUnit: "probability",
		},
	}
	if input.Condition != nil {
		condCopy := *input.Condition
		if len(input.Condition.Findings) > 0 {
			condCopy.Findings = append([]ConditionFinding(nil), input.Condition.Findings...)
		}
		out.Condition = &condCopy
	}
	if input.FaultHistory != nil {
		out.FaultSummary, out.FaultObservationNote = summarizeFaults(*input.FaultHistory)
		out.FaultStatus = classifyFaultStatus(*input.FaultHistory, out.FaultSummary)
		currentWindow := input.FaultHistory.Current
		baselineWindow := input.FaultHistory.Baseline
		out.CurrentFaultWindow = &currentWindow
		out.BaselineFaultWindow = &baselineWindow
	} else {
		out.FaultObservationNote = "fault_history_unavailable"
	}
	if input.Features != nil {
		out.Features = &FeatureProvenance{
			FeatureVersion: input.Features.FeatureVersion,
			WindowStart:    input.Features.WindowStart,
			WindowEnd:      input.Features.WindowEnd,
			Status:         input.Features.Status,
			FeatureCount:   len(input.Features.Features),
		}
	}
	out.DeterministicStatus, out.DeterministicReason = evaluateDeterministicHealth(
		input.LatestEvidence, asOf, maxAge, out.Condition, input.FaultHistory, out.FaultSummary,
	)

	modelsByVersion := collectAvailableModels(input.Model, input.DriveModels)
	if len(modelsByVersion) == 0 || (input.ModelFailure != nil && len(input.DriveModels) == 0) {
		out.Health.UnknownReason = UnknownReasonModelUnavailable
		out.RuleReason = "model_unavailable"
		return finalizeAssessment(out, input.LatestEvidence, maxAge)
	}

	defaultModel := selectPrimaryAvailableModel(input.Model, modelsByVersion)
	setModelAttribution(&out, defaultModel)

	if input.LatestEvidence == nil {
		out.Health.UnknownReason = UnknownReasonInsufficientEvidence
		out.RuleReason = "no_telemetry_evidence"
		return finalizeAssessment(out, nil, maxAge)
	}

	collected := input.LatestEvidence.CollectedAt.UTC()
	if collected.After(asOf) || asOf.Sub(collected) >= maxAge {
		out.Health.UnknownReason = UnknownReasonStaleEvidence
		out.RuleReason = "stale_telemetry_evidence"
		return finalizeAssessment(out, input.LatestEvidence, maxAge)
	}

	var pred ModelPrediction
	if len(input.DriveFeatures) > 0 {
		scored, primaryDrive, primaryVec, incompleteMatched, hadMatchedModel, inferErr := scoreDriveFeatures(input.DriveFeatures, modelsByVersion)
		if inferErr != nil {
			clearModelAttribution(&out)
			out.Health.UnknownReason = UnknownReasonModelUnavailable
			out.RuleReason = "model_inference_failed"
			return finalizeAssessment(out, input.LatestEvidence, maxAge)
		}
		if len(scored) == 0 {
			out.Health.UnknownReason = UnknownReasonInsufficientEvidence
			if incompleteMatched || !hadMatchedModel {
				out.RuleReason = "incomplete_feature_vector"
			} else {
				out.RuleReason = "incomplete_feature_vector"
			}
			return finalizeAssessment(out, input.LatestEvidence, maxAge)
		}
		out.DrivePredictions = scored
		setModelAttribution(&out, modelsByVersion[primaryDrive.FeatureVersion])
		out.Features = &FeatureProvenance{
			FeatureVersion: primaryVec.FeatureVersion,
			WindowStart:    primaryVec.WindowStart,
			WindowEnd:      primaryVec.WindowEnd,
			Status:         primaryVec.Status,
			FeatureCount:   len(primaryVec.Features),
		}
		pred = ModelPrediction{
			Model:        primaryDrive.Model,
			Status:       primaryDrive.Status,
			Logit:        primaryDrive.Logit,
			Probability:  primaryDrive.Probability,
			HorizonHours: primaryDrive.HorizonHours,
		}
	} else {
		if input.Features == nil {
			out.Health.UnknownReason = UnknownReasonInsufficientEvidence
			out.RuleReason = "missing_feature_vector"
			return finalizeAssessment(out, input.LatestEvidence, maxAge)
		}
		m := modelsByVersion[input.Features.FeatureVersion]
		if m == nil {
			out.Health.UnknownReason = UnknownReasonInsufficientEvidence
			out.RuleReason = "incomplete_feature_vector"
			return finalizeAssessment(out, input.LatestEvidence, maxAge)
		}
		setModelAttribution(&out, m)
		var err error
		pred, err = m.Predict(*input.Features)
		if err != nil {
			if errors.Is(err, ErrIncompleteFeatures) {
				out.Health.UnknownReason = UnknownReasonInsufficientEvidence
				out.RuleReason = "incomplete_feature_vector"
				return finalizeAssessment(out, input.LatestEvidence, maxAge)
			}
			clearModelAttribution(&out)
			out.Health.UnknownReason = UnknownReasonModelUnavailable
			out.RuleReason = "model_inference_failed"
			return finalizeAssessment(out, input.LatestEvidence, maxAge)
		}
	}
	out.ModelStatus = pred.Status

	if input.FaultHistory == nil || !input.FaultHistory.Current.Sufficient {
		out.Health.UnknownReason = UnknownReasonInsufficientEvidence
		out.RuleReason = "insufficient_current_fault_window"
		return finalizeAssessment(out, input.LatestEvidence, maxAge)
	}

	finalStatus, unknownReason, ruleReason := combineModelFaultsAndCondition(pred.Status, *input.FaultHistory, out.FaultSummary, out.Condition)
	if finalStatus == HealthStatusUnknown {
		out.Health.UnknownReason = unknownReason
		out.RuleReason = ruleReason
		return finalizeAssessment(out, input.LatestEvidence, maxAge)
	}

	prob := pred.Probability
	horizon := pred.HorizonHours
	out.Health = contracts.HealthV2{
		Status:          finalStatus,
		Probability:     &prob,
		ProbabilityUnit: "probability",
		HorizonHours:    &horizon,
	}
	out.RuleReason = ruleReason
	return finalizeAssessment(out, input.LatestEvidence, maxAge)
}

func validateAssessmentEvidence(e *EvidenceSummary) error {
	if e == nil {
		return nil
	}
	if e.CollectedAt.IsZero() || !lowerHexSHA256Pattern.MatchString(e.PayloadSHA256) || e.TelemetrySchemaVersion != contracts.TelemetryV2Version {
		return errors.New("valid collected_at, payload_sha256, and telemetry.v2 schema_version are required")
	}
	return nil
}

func validateAssessmentWindows(asOf time.Time, features *contracts.FeatureVectorV1, driveFeatures []DriveFeatures, history *FaultHistory) error {
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	start := end.AddDate(0, 0, -(contracts.FeatureWindowDays - 1))
	checkVec := func(v contracts.FeatureVectorV1) error {
		if err := v.Validate(); err != nil {
			return fmt.Errorf("invalid feature vector: %w", err)
		}
		if v.AsOf != asOf.Truncate(time.Second).Format(time.RFC3339) ||
			v.WindowStart != start.Format(time.DateOnly) || v.WindowEnd != end.Format(time.DateOnly) {
			return errors.New("feature vector window does not match as_of")
		}
		return nil
	}
	if features != nil {
		if err := checkVec(*features); err != nil {
			return err
		}
	}
	for _, df := range driveFeatures {
		if err := checkVec(df.Vector); err != nil {
			return err
		}
	}
	if history != nil {
		if !history.AsOf.UTC().Equal(asOf) || !history.Current.From.Equal(start) {
			return errors.New("fault history window does not match as_of")
		}
	}
	return nil
}

func collectAvailableModels(single *EvaluatedModel, byVersion map[string]*EvaluatedModel) map[string]*EvaluatedModel {
	out := make(map[string]*EvaluatedModel, len(byVersion)+1)
	if single != nil {
		out[single.Manifest.FeatureVersion] = single
	}
	for fv, m := range byVersion {
		if m != nil && m.Manifest.FeatureVersion == fv {
			out[fv] = m
		}
	}
	return out
}

func selectPrimaryAvailableModel(single *EvaluatedModel, byVersion map[string]*EvaluatedModel) *EvaluatedModel {
	if single != nil {
		return single
	}
	if m := byVersion[contracts.FeatureVersionHDDSMART7DV1]; m != nil {
		return m
	}
	if m := byVersion[contracts.FeatureVersionNVMeHealth7DV1]; m != nil {
		return m
	}
	for _, m := range byVersion {
		return m
	}
	return nil
}

func setModelAttribution(out *Assessment, m *EvaluatedModel) {
	if m == nil {
		clearModelAttribution(out)
		return
	}
	ref := m.Reference()
	out.Model = &ref
	out.PolicyVersion = m.PolicyVersion
	out.PolicySHA256 = m.PolicySHA256
	out.EvaluationSHA256 = m.EvaluationSHA256
}

func clearModelAttribution(out *Assessment) {
	out.Model = nil
	out.PolicyVersion = ""
	out.PolicySHA256 = ""
	out.EvaluationSHA256 = ""
}

func healthStatusRank(status string) int {
	switch status {
	case HealthStatusCritical:
		return 3
	case HealthStatusDegraded:
		return 2
	case HealthStatusHealthy:
		return 1
	default:
		return 0
	}
}

func scoreDriveFeatures(drives []DriveFeatures, models map[string]*EvaluatedModel) (scored []DrivePrediction, primary DrivePrediction, primaryVec contracts.FeatureVectorV1, incompleteMatched, hadMatchedModel bool, err error) {
	hasPrimary := false
	for _, df := range drives {
		m := models[df.Vector.FeatureVersion]
		if m == nil {
			continue
		}
		hadMatchedModel = true
		pred, predErr := m.Predict(df.Vector)
		if predErr != nil {
			if errors.Is(predErr, ErrIncompleteFeatures) {
				incompleteMatched = true
				continue
			}
			return nil, DrivePrediction{}, contracts.FeatureVectorV1{}, false, true, predErr
		}
		dp := DrivePrediction{
			Drive:            df.Drive,
			FeatureVersion:   df.Vector.FeatureVersion,
			Model:            pred.Model,
			PolicyVersion:    m.PolicyVersion,
			PolicySHA256:     m.PolicySHA256,
			EvaluationSHA256: m.EvaluationSHA256,
			Status:           pred.Status,
			Logit:            pred.Logit,
			Probability:      pred.Probability,
			HorizonHours:     pred.HorizonHours,
		}
		scored = append(scored, dp)
		if !hasPrimary ||
			healthStatusRank(dp.Status) > healthStatusRank(primary.Status) ||
			(healthStatusRank(dp.Status) == healthStatusRank(primary.Status) && dp.Probability > primary.Probability) {
			primary = dp
			primaryVec = df.Vector
			hasPrimary = true
		}
	}
	slices.SortStableFunc(scored, func(a, b DrivePrediction) int {
		if c := cmp.Compare(healthStatusRank(b.Status), healthStatusRank(a.Status)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Probability, a.Probability); c != 0 {
			return c
		}
		return cmp.Compare(a.Drive.ID, b.Drive.ID)
	})
	return scored, primary, primaryVec, incompleteMatched, hadMatchedModel, nil
}

func summarizeFaults(history FaultHistory) (FaultSummary, string) {
	var summary FaultSummary
	summary.TotalTypes = len(history.Faults)
	for _, f := range history.Faults {
		summary.CurrentReports += f.CurrentReports
		summary.BaselineReports += f.BaselineReports
		summary.DuplicateReports += f.DuplicateReports
		switch f.Recurrence {
		case FaultRecurrent:
			summary.RecurrentTypes++
		case FaultIsolated:
			summary.IsolatedTypes++
		case FaultBaselineOnly:
			summary.BaselineOnlyTypes++
		case FaultInsufficientHistory:
			summary.InsufficientHistoryTypes++
		}
	}
	if len(history.Faults) == 0 {
		if history.Current.Sufficient && history.Baseline.Sufficient {
			return summary, "no_log_references_observed_in_sufficient_windows; error collection status is unconfirmed"
		}
		return summary, "no_log_references_observed_with_insufficient_history; missing days are unobserved"
	}
	for _, f := range history.Faults {
		if f.Type != "unclassified" {
			return summary, "classified_fault_reports_compared_against_baseline_window"
		}
	}
	return summary, "log_references_compared_against_baseline_window"
}

func classifyFaultStatus(history FaultHistory, summary FaultSummary) string {
	if summary.RecurrentTypes > 0 {
		return HealthStatusDegraded
	}
	if !history.Current.Sufficient || !history.Baseline.Sufficient || summary.InsufficientHistoryTypes > 0 {
		return HealthStatusUnknown
	}
	return HealthStatusHealthy
}

func hasIncreasingRecurrentFault(history *FaultHistory) bool {
	if history == nil {
		return false
	}
	for _, f := range history.Faults {
		if f.Recurrence == FaultRecurrent && f.CountChange == FaultCountIncreased {
			return true
		}
	}
	return false
}

// AssessDeterministicHealth evaluates telemetry freshness, graded hardware
// wear, and fault history independently of probabilistic ML scoring.
func AssessDeterministicHealth(latest *EvidenceSummary, asOf time.Time, maxAge time.Duration, condition *ConditionAssessment, history *FaultHistory) (status, reason string) {
	if maxAge <= 0 {
		maxAge = MaxEvidenceAge
	}
	var summary FaultSummary
	if history != nil {
		summary, _ = summarizeFaults(*history)
	}
	return evaluateDeterministicHealth(latest, asOf.UTC(), maxAge, condition, history, summary)
}

func evaluateDeterministicHealth(latest *EvidenceSummary, asOf time.Time, maxAge time.Duration, condition *ConditionAssessment, history *FaultHistory, summary FaultSummary) (status, reason string) {
	if latest == nil {
		return HealthStatusUnknown, "no_telemetry_evidence"
	}
	collected := latest.CollectedAt.UTC()
	if collected.After(asOf) || asOf.Sub(collected) >= maxAge {
		return HealthStatusUnknown, "stale_telemetry_evidence"
	}
	hwStatus := ConditionUnknown
	if condition != nil && condition.HardwareStatus != "" {
		hwStatus = condition.HardwareStatus
	}
	hasRecurrent := summary.RecurrentTypes > 0
	hasIncreased := hasIncreasingRecurrentFault(history)
	switch hwStatus {
	case ConditionCritical:
		if hasRecurrent {
			return HealthStatusCritical, "hardware_condition_critical_with_recurrent_faults"
		}
		return HealthStatusCritical, "hardware_condition_critical"
	case ConditionDegraded:
		if hasIncreased {
			return HealthStatusCritical, "hardware_condition_degraded_escalated_by_increasing_recurrent_faults"
		}
		if hasRecurrent {
			return HealthStatusDegraded, "hardware_condition_degraded_with_recurrent_faults"
		}
		return HealthStatusDegraded, "hardware_condition_degraded"
	}
	if hasRecurrent {
		return HealthStatusDegraded, "recurrent_faults"
	}
	if hwStatus == ConditionHealthy {
		if history == nil {
			return HealthStatusUnknown, "fault_history_unavailable"
		}
		if !history.Current.Sufficient || !history.Baseline.Sufficient || summary.InsufficientHistoryTypes > 0 {
			return HealthStatusUnknown, DeterministicReasonNoHardwareProblemsBaselineBuilding
		}
		if summary.IsolatedTypes > 0 {
			return HealthStatusHealthy, "hardware_healthy_with_isolated_fault"
		}
		if summary.BaselineOnlyTypes > 0 {
			return HealthStatusHealthy, "hardware_healthy_with_baseline_only_fault"
		}
		return HealthStatusHealthy, "hardware_healthy_with_sufficient_baseline"
	}
	return HealthStatusUnknown, "insufficient_hardware_condition_evidence"
}

func combineModelFaultsAndCondition(modelStatus string, history FaultHistory, summary FaultSummary, condition *ConditionAssessment) (status, unknownReason, ruleReason string) {
	status, unknownReason, ruleReason = combineModelAndFaults(modelStatus, history, summary)
	if condition == nil {
		return status, unknownReason, ruleReason
	}
	switch condition.HardwareStatus {
	case ConditionCritical:
		if status != HealthStatusCritical {
			return HealthStatusCritical, "", "model_" + modelStatus + "_escalated_by_critical_hardware_condition"
		}
	case ConditionDegraded:
		if status == HealthStatusHealthy || status == HealthStatusUnknown {
			return HealthStatusDegraded, "", "model_" + modelStatus + "_escalated_by_degraded_hardware_condition"
		}
	}
	return status, unknownReason, ruleReason
}

func combineModelAndFaults(modelStatus string, history FaultHistory, summary FaultSummary) (status, unknownReason, ruleReason string) {
	hasRecurrentIncreased := false
	for _, f := range history.Faults {
		if f.Recurrence == FaultRecurrent && f.CountChange == FaultCountIncreased {
			hasRecurrentIncreased = true
			break
		}
	}
	switch modelStatus {
	case HealthStatusCritical:
		if summary.RecurrentTypes > 0 {
			return HealthStatusCritical, "", "model_critical_with_recurrent_faults"
		}
		return HealthStatusCritical, "", "model_critical"
	case HealthStatusDegraded:
		if hasRecurrentIncreased {
			return HealthStatusCritical, "", "model_degraded_escalated_by_increasing_recurrent_faults"
		}
		if summary.RecurrentTypes > 0 {
			return HealthStatusDegraded, "", "model_degraded_with_recurrent_faults"
		}
		return HealthStatusDegraded, "", "model_degraded"
	case HealthStatusHealthy:
		if summary.RecurrentTypes > 0 {
			return HealthStatusDegraded, "", "model_healthy_escalated_by_recurrent_faults"
		}
		if summary.InsufficientHistoryTypes > 0 {
			return HealthStatusUnknown, UnknownReasonInsufficientEvidence, "insufficient_fault_history_for_healthy"
		}
		if !history.Baseline.Sufficient {
			return HealthStatusUnknown, UnknownReasonInsufficientEvidence, "insufficient_fault_baseline_for_healthy"
		}
		if summary.IsolatedTypes > 0 {
			return HealthStatusHealthy, "", "model_healthy_with_isolated_fault"
		}
		if summary.BaselineOnlyTypes > 0 {
			return HealthStatusHealthy, "", "model_healthy_with_baseline_only_fault"
		}
		return HealthStatusHealthy, "", "model_healthy_with_sufficient_baseline"
	default:
		return HealthStatusUnknown, UnknownReasonModelUnavailable, "model_unavailable"
	}
}

// SignalCoverageInput supplies the assessment inputs needed to compute a
// structured SignalCoverageV1 summary without inventing missing observations.
type SignalCoverageInput struct {
	HasEvidence      bool
	StaleEvidence    bool
	Condition        *ConditionAssessment
	CurrentFaults    *FaultWindow
	BaselineFaults   *FaultWindow
	FaultStatus      string
	ModelStatus      string
	ModelEvaluated   bool
	ModelUnavailable bool
	ModelExpired     bool
}

// ComputeSignalCoverage classifies each expected assessment signal group as
// evaluated or missing with an explicit reason.
func ComputeSignalCoverage(in SignalCoverageInput) contracts.SignalCoverageV1 {
	expected := []string{
		contracts.SignalGroupHardwareWear,
		contracts.SignalGroupOperationalPressure,
		contracts.SignalGroupFaultHistory,
		contracts.SignalGroupModelForecast,
	}
	evaluated := make([]string, 0, len(expected))
	missing := make([]contracts.SignalCoverageMissingGroupV1, 0, len(expected))
	addMissing := func(group, reason, detail string) {
		missing = append(missing, contracts.SignalCoverageMissingGroupV1{
			Group:  group,
			Reason: reason,
			Detail: detail,
		})
	}

	// 1. Hardware wear
	switch {
	case !in.HasEvidence:
		addMissing(contracts.SignalGroupHardwareWear, contracts.SignalMissingNotReported, "no telemetry sample")
	case in.StaleEvidence:
		addMissing(contracts.SignalGroupHardwareWear, contracts.SignalMissingStaleEvidence, "latest telemetry exceeded freshness window")
	case in.Condition != nil && in.Condition.HardwareStatus != "" && in.Condition.HardwareStatus != ConditionUnknown:
		evaluated = append(evaluated, contracts.SignalGroupHardwareWear)
	case in.Condition == nil || !in.Condition.Reported:
		addMissing(contracts.SignalGroupHardwareWear, contracts.SignalMissingNotReported, "sample reported no condition block")
	default:
		addMissing(contracts.SignalGroupHardwareWear, contracts.SignalMissingSensorUnavailable, "no graded battery or storage wear counters")
	}

	// 2. Operational pressure
	switch {
	case !in.HasEvidence:
		addMissing(contracts.SignalGroupOperationalPressure, contracts.SignalMissingNotReported, "no telemetry sample")
	case in.StaleEvidence:
		addMissing(contracts.SignalGroupOperationalPressure, contracts.SignalMissingStaleEvidence, "latest telemetry exceeded freshness window")
	case in.Condition != nil && in.Condition.OperationalStatus != "" && in.Condition.OperationalStatus != ConditionUnknown:
		evaluated = append(evaluated, contracts.SignalGroupOperationalPressure)
	default:
		reason := contracts.SignalMissingNotReported
		detail := "no operational metrics evaluated"
		if in.Condition != nil {
			hasInfo := false
			hasUnknown := false
			for _, f := range in.Condition.Findings {
				if f.Domain != DomainOperationalPressure {
					continue
				}
				if f.Status == ConditionInfo {
					hasInfo = true
				} else if f.Status == ConditionUnknown {
					hasUnknown = true
				}
			}
			if hasInfo {
				reason = contracts.SignalMissingInsufficientSample
				detail = fmt.Sprintf("fewer than %d samples for sustained window", SustainedWindowMinSamples)
			} else if hasUnknown {
				reason = contracts.SignalMissingSensorUnavailable
				detail = "operational sensors unavailable"
			}
		}
		addMissing(contracts.SignalGroupOperationalPressure, reason, detail)
	}

	// 3. Fault history
	switch {
	case !in.HasEvidence:
		addMissing(contracts.SignalGroupFaultHistory, contracts.SignalMissingNotReported, "no telemetry sample")
	case in.StaleEvidence:
		addMissing(contracts.SignalGroupFaultHistory, contracts.SignalMissingStaleEvidence, "latest telemetry exceeded freshness window")
	case in.FaultStatus != "" && in.FaultStatus != HealthStatusUnknown:
		evaluated = append(evaluated, contracts.SignalGroupFaultHistory)
	case in.CurrentFaults == nil || in.BaselineFaults == nil:
		addMissing(contracts.SignalGroupFaultHistory, contracts.SignalMissingNotReported, "fault history unavailable")
	default:
		detail := fmt.Sprintf("current %d/%dd, baseline %d/%dd",
			in.CurrentFaults.SampledDays, in.CurrentFaults.Days,
			in.BaselineFaults.SampledDays, in.BaselineFaults.Days)
		addMissing(contracts.SignalGroupFaultHistory, contracts.SignalMissingBaselineBuilding, detail)
	}

	// 4. Model forecast
	modelScored := in.ModelEvaluated || (in.ModelStatus != "" && in.ModelStatus != HealthStatusUnknown)
	switch {
	case in.HasEvidence && !in.StaleEvidence && !in.ModelExpired && modelScored:
		evaluated = append(evaluated, contracts.SignalGroupModelForecast)
	case in.ModelUnavailable:
		addMissing(contracts.SignalGroupModelForecast, contracts.SignalMissingModelUnavailable, "no approved model available")
	case !in.HasEvidence:
		addMissing(contracts.SignalGroupModelForecast, contracts.SignalMissingNotReported, "no telemetry sample")
	case in.StaleEvidence:
		addMissing(contracts.SignalGroupModelForecast, contracts.SignalMissingStaleEvidence, "latest telemetry exceeded freshness window")
	case in.ModelExpired:
		addMissing(contracts.SignalGroupModelForecast, contracts.SignalMissingStaleEvidence, "latest model forecast expired")
	default:
		addMissing(contracts.SignalGroupModelForecast, contracts.SignalMissingFeatureIncomplete, "feature history incomplete for active model")
	}

	return contracts.SignalCoverageV1{
		SchemaVersion:   contracts.SignalCoverageV1Version,
		EvaluatedGroups: evaluated,
		ExpectedGroups:  expected,
		MissingGroups:   missing,
	}
}

func finalizeAssessment(out Assessment, latest *EvidenceSummary, maxAge time.Duration) (Assessment, error) {
	stale := latest != nil && (latest.CollectedAt.UTC().After(out.AsOf) || out.AsOf.Sub(latest.CollectedAt.UTC()) >= maxAge)
	out.SignalCoverage = ComputeSignalCoverage(SignalCoverageInput{
		HasEvidence:      latest != nil,
		StaleEvidence:    stale,
		Condition:        out.Condition,
		CurrentFaults:    out.CurrentFaultWindow,
		BaselineFaults:   out.BaselineFaultWindow,
		FaultStatus:      out.FaultStatus,
		ModelStatus:      out.ModelStatus,
		ModelUnavailable: out.Health.UnknownReason == UnknownReasonModelUnavailable,
	})
	if err := out.SignalCoverage.Validate(); err != nil {
		return Assessment{}, fmt.Errorf("invalid signal coverage: %w", err)
	}
	if latest == nil {
		return out, nil
	}
	expires := out.AsOf.Add(maxAge)
	forecasts := []contracts.FaultForecastV2{}
	if out.Health.Status != HealthStatusUnknown {
		expires = latest.CollectedAt.Add(maxAge)
		if len(out.DrivePredictions) > 0 {
			limit := min(len(out.DrivePredictions), 8)
			forecasts = make([]contracts.FaultForecastV2, 0, limit)
			for _, dp := range out.DrivePredictions[:limit] {
				forecasts = append(forecasts, contracts.FaultForecastV2{
					Category:        "storage",
					Probability:     dp.Probability,
					ProbabilityUnit: "probability",
					HorizonHours:    dp.HorizonHours,
				})
			}
		} else if out.Health.Probability != nil && out.Health.HorizonHours != nil {
			forecasts = []contracts.FaultForecastV2{{
				Category:        "storage",
				Probability:     *out.Health.Probability,
				ProbabilityUnit: "probability",
				HorizonHours:    *out.Health.HorizonHours,
			}}
		}
	}
	prediction := contracts.PredictionV2{
		SchemaVersion: contracts.PredictionV2Version,
		DeviceID:      out.DeviceID,
		Model:         out.Model,
		Evidence: &contracts.EvidenceV2{
			Digest:                 latest.PayloadSHA256,
			TelemetrySchemaVersion: latest.TelemetrySchemaVersion,
		},
		GeneratedAt: out.AsOf,
		ExpiresAt:   expires,
		Health:      out.Health,
		Forecasts:   forecasts,
	}
	if err := prediction.Validate(); err != nil {
		return Assessment{}, fmt.Errorf("invalid prediction output: %w", err)
	}
	out.Prediction = &prediction
	return out, nil
}
