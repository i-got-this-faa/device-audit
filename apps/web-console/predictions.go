package webconsole

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

// ErrPredictionEvidenceDenied reports that a persisted prediction's evidence
// or model reference was missing, out of scope or failed its integrity check.
// The console then shows no risk value from that page.
var ErrPredictionEvidenceDenied = errors.New("prediction evidence reference denied")

// PredictionReader is the durable prediction history the console reads.
type PredictionReader interface {
	// PredictionHistory pages one device's records with from <= as_of < to.
	PredictionHistory(ctx context.Context, deviceID string, from, to time.Time, after string, limit int) (contracts.PredictionHistoryV1, error)
	// LatestPrediction returns the newest record; ErrDeviceNotFound means
	// the device has none (the history read checks the device first).
	LatestPrediction(ctx context.Context, deviceID string) (contracts.LatestPredictionV1, error)
}

// FaultHistoryReader optionally supplies classified per-type ML10 fault
// recurrence for the device predictions view.
type FaultHistoryReader interface {
	DeviceFaultHistory(ctx context.Context, deviceID string, asOf time.Time) (health.FaultHistory, error)
}

// FaultRecurrenceRow summarizes one classified fault type across the 7-day
// current and 21-day baseline windows.
type FaultRecurrenceRow struct {
	Type             string
	Recurrence       string
	RecurrenceLabel  string
	CountChange      string
	CurrentReports   int
	BaselineReports  int
	CurrentDays      int
	BaselineDays     int
	DuplicateReports int
}

// FaultRecurrenceView surfaces the classified fault-recurrence health layer
// separately from model forecasts, hardware wear, and operational load.
type FaultRecurrenceView struct {
	State              string
	CurrentSampled     int
	CurrentDays        int
	CurrentSufficient  bool
	BaselineSampled    int
	BaselineDays       int
	BaselineSufficient bool
	RecurrentCount     int
	Rows               []FaultRecurrenceRow
}

// DefaultPredictionWindow is the window shown when the URL names none.
const DefaultPredictionWindow = 7 * 24 * time.Hour

type PredictionEvidence struct {
	Sequence                     uint64
	CollectedAt, ReceivedAt      string
	PayloadSHA256, RequestSHA256 string
	Source, TelemetrySchema      string
	FixtureSource                bool
	HistoryURL                   string
}

type PredictionForecast struct {
	Category, Risk, Horizon string
}

// PredictionRecord is one persisted assessment. Risk is "Unknown" whenever
// the record's probability is null; it is never rendered as zero.
type PredictionRecord struct {
	ID                                uint64
	AsOf, RecordedAt, ExpiresAt       string
	Status, StatusLabel               string
	RiskKnown                         bool
	Risk, Horizon                     string
	UnknownReason, UnknownExplanation string
	// UnknownWaiting marks an explanation that needs no admin action.
	UnknownWaiting           bool
	Expired, StaleEvidence   bool
	RuleReason, RulesVersion string
	ModelStatus, ModelError  string
	Model                    *contracts.PredictionModelProvenanceV1
	Evidence                 *PredictionEvidence
	Features                 contracts.PredictionFeatureRefV1
	FeatureExplanation       string
	Fault                    contracts.PredictionFaultBaselineRefV1
	FaultExplanation         string
	Coverage                 *SignalCoverageView
	Forecasts                []PredictionForecast
}

// PredictionCurrent is the controller-clock view of the newest record.
type PredictionCurrent struct {
	EvaluatedAt         string
	Status, StatusLabel string
	RiskKnown           bool
	Risk, Horizon       string
	UnknownReason       string
	UnknownExplanation  string
	UnknownWaiting      bool
	Expired             bool
	Record              PredictionRecord
}

// SignalCoverageGroupView is one evaluated or missing group inside the
// compact signal coverage disclosure.
type SignalCoverageGroupView struct {
	Group       string
	Label       string
	Evaluated   bool
	Reason      string
	ReasonLabel string
	Detail      string
}

// SignalCoverageView presents SignalCoverageV1 in one summary line
// ("based on X of Y signal groups; missing: …") with per-group details behind
// disclosure.
type SignalCoverageView struct {
	EvaluatedCount int
	ExpectedCount  int
	Summary        string
	MissingSummary string
	Groups         []SignalCoverageGroupView
}

// DeterministicHealthView surfaces the deterministic hardware-wear and fault
// baseline assessment alongside structured signal coverage. When fresh
// telemetry has graded healthy hardware wear and no recurrent faults while the
// 7d/21d fault baseline is building, Status stays "unknown" (never "healthy")
// while StatusLabel renders "Reported wear within limits (fault history building)".
type DeterministicHealthView struct {
	Status      string
	StatusLabel string
	Reason      string
	Coverage    SignalCoverageView
}

// PredictionView is the per-device prediction presentation. State is one of
// ready, empty, not-configured, not-found, invalid, denied or error.
type PredictionView struct {
	State, DeviceID, DeviceURL string
	From, To, MaxWindow        string
	Presets                    []HistoryPreset
	Current                    *PredictionCurrent
	Assessment                 *DeterministicHealthView
	Condition                  *ConditionView
	FaultRecurrence            *FaultRecurrenceView
	Records                    []PredictionRecord
	NextURL                    string
	Paged                      bool
}

// IsDevicePredictionsPath extends the login return allowlist to prediction pages.
func IsDevicePredictionsPath(path string) bool {
	rest, ok := strings.CutPrefix(path, "/console/devices/")
	id, tail, found := strings.Cut(rest, "/")
	return ok && found && tail == "predictions" && deviceIDPattern.MatchString(id)
}

// DevicePredictions renders one bounded page of a device's persisted
// prediction history plus its current controller-clock assessment. Any denied
// or unreadable reference withholds every risk value on the page.
func DevicePredictions(ctx context.Context, reader DeviceReader, query url.Values, deviceID string, now time.Time) (*PredictionView, int, error) {
	now = now.UTC().Truncate(time.Second)
	view := &PredictionView{DeviceID: deviceID, DeviceURL: "/console/devices/" + url.PathEscape(deviceID),
		MaxWindow: contracts.PredictionHistoryWindowMaxV1.String()}
	for key, values := range query {
		if (key != "from" && key != "to" && key != "after") || len(values) != 1 || values[0] == "" {
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
	}
	if query.Has("from") != query.Has("to") || (query.Has("after") && !query.Has("from")) {
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	}
	from, to := now.Add(-DefaultPredictionWindow), now
	if query.Has("from") {
		var errFrom, errTo error
		from, errFrom = time.Parse(time.RFC3339Nano, query.Get("from"))
		to, errTo = time.Parse(time.RFC3339Nano, query.Get("to"))
		if errFrom != nil || errTo != nil {
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
		from, to = from.UTC(), to.UTC()
	}
	view.From, view.To = from.Format(time.RFC3339Nano), to.Format(time.RFC3339Nano)
	for _, preset := range []struct {
		label string
		span  time.Duration
	}{{"Last 24 hours", 24 * time.Hour}, {"Last 7 days", 7 * 24 * time.Hour}, {"Last 31 days", contracts.PredictionHistoryWindowMaxV1}} {
		view.Presets = append(view.Presets, HistoryPreset{preset.label, predictionsURL(view.DeviceURL, now.Add(-preset.span), now, "")})
	}
	predictions, ok := reader.(PredictionReader)
	if reader == nil || !ok {
		view.State = "not-configured"
		return view, http.StatusOK, nil
	}
	after := query.Get("after")
	page, err := predictions.PredictionHistory(ctx, deviceID, from, to, after, contracts.PredictionHistoryPageDefaultV1)
	if err != nil {
		return predictionFailure(view, err)
	}
	var latestRecord *contracts.PredictionHistoryRecordV1
	latest, err := predictions.LatestPrediction(ctx, deviceID)
	switch {
	case errors.Is(err, ErrDeviceNotFound):
		// The history read already found the device: it has no assessment.
	case err != nil:
		return predictionFailure(view, err)
	default:
		rec := latest.Record
		latestRecord = &rec
		view.Current = currentPrediction(latest, view.DeviceURL)
	}
	for _, record := range page.Records {
		view.Records = append(view.Records, predictionRecord(record, now, view.DeviceURL))
	}
	view.State, view.Paged = "ready", after != ""
	if len(view.Records) == 0 {
		view.State = "empty"
	}
	if page.NextAfter != nil {
		view.NextURL = predictionsURL(view.DeviceURL, from, to, *page.NextAfter)
	}
	// A failed condition read is logged by the caller and shown as such; it
	// does not withhold the verified prediction history.
	condition, latestSample, condAssessment, condErr := deviceConditionDetailed(ctx, reader, deviceID, now)
	view.Condition = condition
	var faultHistory *health.FaultHistory
	if faultReader, ok := reader.(FaultHistoryReader); ok {
		fh, fhView := deviceFaultRecurrenceDetailed(ctx, faultReader, deviceID, now)
		faultHistory = fh
		view.FaultRecurrence = fhView
	}
	if condErr == nil {
		view.Assessment = buildDeterministicHealthView(latestSample, condAssessment, faultHistory, view.Current, latestRecord, now)
	}
	return view, http.StatusOK, condErr
}

var recurrenceLabels = map[health.FaultRecurrence]string{
	health.FaultRecurrent:           "Recurrent",
	health.FaultIsolated:            "Isolated",
	health.FaultBaselineOnly:        "Baseline only",
	health.FaultInsufficientHistory: "Insufficient history",
}

var signalGroupLabels = map[string]string{
	contracts.SignalGroupHardwareWear:        "hardware wear",
	contracts.SignalGroupOperationalPressure: "operational & thermal",
	contracts.SignalGroupFaultHistory:        "fault history",
	contracts.SignalGroupModelForecast:       "model forecast",
}

var signalMissingReasonLabels = map[string]string{
	contracts.SignalMissingNotReported:        "Not reported",
	contracts.SignalMissingSensorUnavailable:  "Sensor unavailable",
	contracts.SignalMissingBaselineBuilding:   "Fault history building",
	contracts.SignalMissingInsufficientSample: "Insufficient samples",
	contracts.SignalMissingModelUnavailable:   "Model unavailable",
	contracts.SignalMissingFeatureIncomplete:  "Feature window incomplete",
	contracts.SignalMissingStaleEvidence:      "Stale evidence",
	contracts.SignalMissingNotApplicable:      "Not applicable",
}

func deterministicStatusLabel(status, reason string) string {
	if status == health.HealthStatusUnknown && reason == health.DeterministicReasonNoHardwareProblemsBaselineBuilding {
		return "Reported wear within limits (fault history building)"
	}
	switch status {
	case health.HealthStatusHealthy:
		return "Reported wear within limits · no recurrent faults"
	case health.HealthStatusDegraded:
		return "Degraded"
	case health.HealthStatusCritical:
		return "Critical"
	default:
		switch reason {
		case "no_telemetry_evidence":
			return "No retained telemetry"
		case "stale_telemetry_evidence":
			return "Telemetry out of date"
		case "fault_history_unavailable":
			return "Fault history unavailable"
		default:
			return "No graded wear readings"
		}
	}
}

func formatSignalCoverageView(cov contracts.SignalCoverageV1) SignalCoverageView {
	evalSet := make(map[string]bool, len(cov.EvaluatedGroups))
	for _, g := range cov.EvaluatedGroups {
		evalSet[g] = true
	}
	missingMap := make(map[string]contracts.SignalCoverageMissingGroupV1, len(cov.MissingGroups))
	missingLabels := make([]string, 0, len(cov.MissingGroups))
	for _, m := range cov.MissingGroups {
		missingMap[m.Group] = m
		label := signalGroupLabels[m.Group]
		if label == "" {
			label = m.Group
		}
		missingLabels = append(missingLabels, label)
	}
	groups := make([]SignalCoverageGroupView, 0, len(cov.ExpectedGroups))
	for _, g := range cov.ExpectedGroups {
		label := signalGroupLabels[g]
		if label == "" {
			label = g
		}
		if evalSet[g] {
			groups = append(groups, SignalCoverageGroupView{Group: g, Label: label, Evaluated: true})
			continue
		}
		m := missingMap[g]
		reasonLabel := signalMissingReasonLabels[m.Reason]
		if reasonLabel == "" {
			reasonLabel = m.Reason
		}
		groups = append(groups, SignalCoverageGroupView{
			Group:       g,
			Label:       label,
			Evaluated:   false,
			Reason:      m.Reason,
			ReasonLabel: reasonLabel,
			Detail:      m.Detail,
		})
	}
	missingSummary := strings.Join(missingLabels, ", ")
	summary := fmt.Sprintf("based on %d of %d signal groups", len(cov.EvaluatedGroups), len(cov.ExpectedGroups))
	if missingSummary != "" {
		summary += "; missing: " + missingSummary
	}
	return SignalCoverageView{
		EvaluatedCount: len(cov.EvaluatedGroups),
		ExpectedCount:  len(cov.ExpectedGroups),
		Summary:        summary,
		MissingSummary: missingSummary,
		Groups:         groups,
	}
}

func buildDeterministicHealthView(latest *contracts.LatestSampleV1, cond *health.ConditionAssessment, faultHistory *health.FaultHistory, current *PredictionCurrent, latestRecord *contracts.PredictionHistoryRecordV1, now time.Time) *DeterministicHealthView {
	var evidence *health.EvidenceSummary
	if latest != nil {
		evidence = &health.EvidenceSummary{
			Sequence:               latest.Sequence,
			CollectedAt:            latest.CollectedAt,
			TelemetrySchemaVersion: contracts.TelemetryV2Version,
		}
	}
	status, reason := health.AssessDeterministicHealth(evidence, now, health.MaxEvidenceAge, cond, faultHistory)
	stale := latest != nil && (latest.CollectedAt.UTC().After(now.UTC()) || now.UTC().Sub(latest.CollectedAt.UTC()) >= health.MaxEvidenceAge)

	var currentFaults, baselineFaults *health.FaultWindow
	faultStatus := health.HealthStatusUnknown
	if faultHistory != nil {
		c := faultHistory.Current
		b := faultHistory.Baseline
		currentFaults = &c
		baselineFaults = &b
		hasRecurrent := false
		hasInsufficient := false
		for _, f := range faultHistory.Faults {
			if f.Recurrence == health.FaultRecurrent {
				hasRecurrent = true
			}
			if f.Recurrence == health.FaultInsufficientHistory {
				hasInsufficient = true
			}
		}
		switch {
		case hasRecurrent:
			faultStatus = health.HealthStatusDegraded
		case c.Sufficient && b.Sufficient && !hasInsufficient:
			faultStatus = health.HealthStatusHealthy
		}
	}

	modelStatus := health.HealthStatusUnknown
	modelEvaluated := false
	modelUnavailable := false
	modelExpired := false
	switch {
	case current == nil:
		// No record does not establish whether a model is installed.
	// A missing model stays the cause after its record expires: fresh
	// telemetry would not produce a forecast either.
	case current.UnknownReason == health.UnknownReasonModelUnavailable || current.Record.ModelStatus == "unavailable":
		modelUnavailable = true
	case current.Expired || current.UnknownReason == health.UnknownReasonStaleEvidence:
		modelExpired = true
	case latestRecord != nil && latestRecord.SignalCoverage != nil:
		for _, g := range latestRecord.SignalCoverage.EvaluatedGroups {
			if g == contracts.SignalGroupModelForecast {
				modelEvaluated = true
				break
			}
		}
		if !modelEvaluated {
			for _, m := range latestRecord.SignalCoverage.MissingGroups {
				if m.Group != contracts.SignalGroupModelForecast {
					continue
				}
				switch m.Reason {
				case contracts.SignalMissingModelUnavailable:
					modelUnavailable = true
				case contracts.SignalMissingStaleEvidence:
					modelExpired = true
				}
				break
			}
		}
	case current.Record.ModelStatus == health.HealthStatusHealthy ||
		current.Record.ModelStatus == health.HealthStatusDegraded ||
		current.Record.ModelStatus == health.HealthStatusCritical:
		modelStatus = current.Record.ModelStatus
	case current.RiskKnown && current.Status != health.HealthStatusUnknown:
		modelStatus = current.Status
	case current.Record.ModelStatus == "ready" &&
		current.Record.Features.Status == contracts.FeatureStatusComplete &&
		(current.Record.RuleReason == "insufficient_current_fault_window" ||
			current.Record.RuleReason == "insufficient_fault_baseline_for_healthy" ||
			current.Record.RuleReason == "insufficient_fault_history_for_healthy"):
		modelEvaluated = true
	}

	cov := health.ComputeSignalCoverage(health.SignalCoverageInput{
		HasEvidence:      latest != nil,
		StaleEvidence:    stale,
		Condition:        cond,
		CurrentFaults:    currentFaults,
		BaselineFaults:   baselineFaults,
		FaultStatus:      faultStatus,
		ModelStatus:      modelStatus,
		ModelEvaluated:   modelEvaluated,
		ModelUnavailable: modelUnavailable,
		ModelExpired:     modelExpired,
	})
	for i, missing := range cov.MissingGroups {
		switch missing.Group {
		case contracts.SignalGroupModelForecast:
			if current == nil && latest != nil && !stale {
				cov.MissingGroups[i].Reason = contracts.SignalMissingNotReported
				cov.MissingGroups[i].Detail = "no assessment recorded"
			}
		case contracts.SignalGroupFaultHistory:
			if faultHistory != nil && faultHistory.Current.SampledDays+faultHistory.Baseline.SampledDays == 0 && !stale && latest != nil {
				cov.MissingGroups[i].Reason = contracts.SignalMissingNotReported
				cov.MissingGroups[i].Detail = "no sampled fault days"
				if reason == health.DeterministicReasonNoHardwareProblemsBaselineBuilding {
					reason = "fault_history_unavailable"
				}
			}
		}
	}
	return &DeterministicHealthView{
		Status:      status,
		StatusLabel: deterministicStatusLabel(status, reason),
		Reason:      reason,
		Coverage:    formatSignalCoverageView(cov),
	}
}

func deviceFaultRecurrenceDetailed(ctx context.Context, reader FaultHistoryReader, deviceID string, asOf time.Time) (*health.FaultHistory, *FaultRecurrenceView) {
	h, err := reader.DeviceFaultHistory(ctx, deviceID, asOf)
	if err != nil {
		return nil, &FaultRecurrenceView{State: "error"}
	}
	out := &FaultRecurrenceView{
		State:              "ready",
		CurrentSampled:     h.Current.SampledDays,
		CurrentDays:        h.Current.Days,
		CurrentSufficient:  h.Current.Sufficient,
		BaselineSampled:    h.Baseline.SampledDays,
		BaselineDays:       h.Baseline.Days,
		BaselineSufficient: h.Baseline.Sufficient,
		Rows:               make([]FaultRecurrenceRow, 0, len(h.Faults)),
	}
	for _, f := range h.Faults {
		if f.Recurrence == health.FaultRecurrent {
			out.RecurrentCount++
		}
		label := recurrenceLabels[f.Recurrence]
		if label == "" {
			label = string(f.Recurrence)
		}
		out.Rows = append(out.Rows, FaultRecurrenceRow{
			Type:             f.Type,
			Recurrence:       string(f.Recurrence),
			RecurrenceLabel:  label,
			CountChange:      string(f.CountChange),
			CurrentReports:   f.CurrentReports,
			BaselineReports:  f.BaselineReports,
			CurrentDays:      f.CurrentDays,
			BaselineDays:     f.BaselineDays,
			DuplicateReports: f.DuplicateReports,
		})
	}
	return &h, out
}

func predictionFailure(view *PredictionView, err error) (*PredictionView, int, error) {
	view.Current, view.Records, view.NextURL = nil, nil, ""
	switch {
	case errors.Is(err, ErrDeviceNotFound):
		view.State = "not-found"
		return view, http.StatusNotFound, nil
	case errors.Is(err, ErrDeviceQueryInvalid):
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	case errors.Is(err, ErrPredictionEvidenceDenied):
		view.State = "denied"
		return view, http.StatusBadGateway, err
	}
	view.State = "error"
	return view, http.StatusServiceUnavailable, err
}

func predictionsURL(deviceURL string, from, to time.Time, after string) string {
	values := url.Values{"from": {from.UTC().Format(time.RFC3339Nano)}, "to": {to.UTC().Format(time.RFC3339Nano)}}
	if after != "" {
		values.Set("after", after)
	}
	return deviceURL + "/predictions?" + values.Encode()
}

var statusLabels = map[string]string{"healthy": "Healthy", "degraded": "Degraded", "critical": "Critical", "unknown": "Unknown health"}

var unknownReasons = map[string]string{
	"insufficient_evidence": "Not enough evidence for an assessment. Check telemetry collection and wait for more samples.",
	"model_unavailable":     "No prediction model available. Automatic hardware wear checks still run. To turn on forecasts, promote an approved model through the model registry API.",
	"stale_evidence":        "The evidence was too old to assess current health. Check the agent for fresh telemetry.",
}

func riskText(h contracts.HealthV2) (bool, string, string) {
	if h.Probability == nil {
		return false, "Unknown", "Unknown"
	}
	horizon := "Unknown"
	if h.HorizonHours != nil {
		horizon = strconv.FormatUint(uint64(*h.HorizonHours), 10) + " hours"
	}
	return true, formatProbability(*h.Probability), horizon
}

func formatProbability(p float64) string {
	return strconv.FormatFloat(p*100, 'f', -1, 64) + "% failure probability"
}

func unknownLabel(reason string) string {
	switch reason {
	case health.UnknownReasonStaleEvidence:
		return "Stale evidence"
	case health.UnknownReasonModelUnavailable:
		return "Model unavailable"
	default:
		return "Insufficient evidence"
	}
}

// unknownExplanation tells the admin why a record has no verdict and whether
// to act. Missing days are split from missing readings, but a device that was
// off cannot be told from a stopped agent, so both still ask for a check. The
// two *_for_healthy rules are reached only after the model scored the device
// healthy, so they say the device looks fine so far and need no action.
// waiting is true when the text asks the admin only to wait.
func unknownExplanation(reason string, r contracts.PredictionHistoryRecordV1) (text string, waiting bool) {
	current, baseline := r.FaultBaseline.Current, r.FaultBaseline.Baseline
	if reason == health.UnknownReasonInsufficientEvidence {
		switch r.RuleReason {
		case "insufficient_fault_baseline_for_healthy":
			if more := daysToSufficient(baseline); more > 0 {
				return fmt.Sprintf("The model sees low risk so far. A verdict also needs %d more sampled days of fault history (%d of %d baseline days so far). No action needed while the agent keeps reporting.",
					more, baseline.SampledDays, baseline.Days), true
			}
			return "The model sees low risk so far. A verdict needs more days of fault history. No action needed while the agent keeps reporting.", true
		case "insufficient_fault_history_for_healthy":
			return "The model sees low risk so far. A recently seen fault needs more days to classify as one-off or recurring. No action needed while the agent keeps reporting.", true
		case "insufficient_current_fault_window":
			if current.Days > 0 {
				return fmt.Sprintf("Only %d of the last %d days have samples. Keep the device on and reporting; if it was on, check that the agent service is running.",
					current.SampledDays, current.Days), false
			}
			return "Too few sampled fault days. Check error collection and allow more days to accumulate.", false
		case "incomplete_feature_vector":
			switch {
			case current.Days > 0 && current.SampledDays < current.Days:
				return fmt.Sprintf("The forecast needs a storage reading on each of the last %d days, and the device reported on %d of them. If it was on those days, check that the agent service is running. Otherwise the forecast returns after %d days in a row with readings.",
					current.Days, current.SampledDays, current.Days), false
			case current.Days > 0:
				return "The device reported every day, but the forecast has no complete storage readings. Check that the agent service can read SMART data. Drives without a forecast model, such as SATA SSDs, are graded by hardware wear only.", false
			}
			return "Model inputs incomplete. Check storage telemetry and allow more samples.", false
		}
	}
	if reason == health.UnknownReasonModelUnavailable && r.RuleReason == "model_inference_failed" {
		return "Model scoring failed. Check the controller logs.", false
	}
	if text, ok := unknownReasons[reason]; ok {
		return text, false
	}
	if reason == "" {
		return "", false
	}
	return "Assessment unavailable (" + reason + "). Review the recorded evidence.", false
}

// daysToSufficient is how many more sampled days a fault window needs to reach
// the two-thirds coverage that health.CompareFaultHistory calls sufficient.
func daysToSufficient(w contracts.PredictionFaultWindowRefV1) int {
	need := (w.Days*2 + 2) / 3
	return max(need-w.SampledDays, 0)
}

// Keep incomplete records out of both the current card and historical charts.
func predictionReason(h contracts.HealthV2, r contracts.PredictionHistoryRecordV1) string {
	if h.UnknownReason != "" {
		return h.UnknownReason
	}
	if h.Status == health.HealthStatusUnknown || statusLabels[h.Status] == "" ||
		h.Probability == nil || h.HorizonHours == nil || *h.HorizonHours == 0 ||
		r.Evidence == nil || r.Prediction == nil || r.ExpiresAt == nil || r.Features.Status != contracts.FeatureStatusComplete {
		return health.UnknownReasonInsufficientEvidence
	}
	if r.ModelStatus == "unavailable" || r.ModelStatus == "unknown" || r.ModelStatus == "" || r.ModelProvenance == nil {
		return health.UnknownReasonModelUnavailable
	}
	return ""
}

func predictionRecord(r contracts.PredictionHistoryRecordV1, now time.Time, deviceURL string) PredictionRecord {
	if reason := predictionReason(r.Health, r); reason != "" {
		r.Health = contracts.HealthV2{Status: health.HealthStatusUnknown, UnknownReason: reason}
	}
	row := PredictionRecord{ID: r.ID, AsOf: utc(r.AsOf), RecordedAt: utc(r.RecordedAt), Status: r.Health.Status,
		StatusLabel: statusLabels[r.Health.Status], UnknownReason: r.Health.UnknownReason,
		RuleReason: r.RuleReason, RulesVersion: r.RulesVersion,
		ModelStatus: r.ModelStatus, ModelError: r.ModelError, Model: r.ModelProvenance, Features: r.Features, Fault: r.FaultBaseline,
		StaleEvidence: r.Health.UnknownReason == "stale_evidence"}
	row.UnknownExplanation, row.UnknownWaiting = unknownExplanation(r.Health.UnknownReason, r)
	if row.Status == health.HealthStatusUnknown {
		row.StatusLabel = unknownLabel(row.UnknownReason)
	}
	row.RiskKnown, row.Risk, row.Horizon = riskText(r.Health)
	if r.ExpiresAt != nil {
		row.ExpiresAt = utc(*r.ExpiresAt)
		row.Expired = !now.Before(*r.ExpiresAt)
	}
	if r.Evidence != nil {
		e := r.Evidence
		window := e.CollectedAt.UTC().Truncate(time.Second)
		row.Evidence = &PredictionEvidence{Sequence: e.Sequence, CollectedAt: utc(e.CollectedAt), ReceivedAt: utc(e.ReceivedAt),
			PayloadSHA256: e.PayloadSHA256, RequestSHA256: e.RequestSHA256, Source: e.Source, TelemetrySchema: e.TelemetrySchemaVersion,
			FixtureSource: e.Source != "endpoint", HistoryURL: historyURL(deviceURL, window, window.Add(time.Second), "")}
	}
	row.FeatureExplanation = fmt.Sprintf("Feature set %s, window %s to %s: %s, %d features from %d samples.",
		r.Features.FeatureVersion, r.Features.WindowStart, r.Features.WindowEnd, r.Features.Status, r.Features.FeatureCount, r.Features.SamplesRead)
	if r.Features.WindowStart == "" || r.Features.WindowEnd == "" {
		row.FeatureExplanation = "No feature window recorded."
		if r.Features.SamplesRead > 0 {
			row.FeatureExplanation = fmt.Sprintf("%d features from %d samples. Window timestamps unavailable.", r.Features.FeatureCount, r.Features.SamplesRead)
		}
	}
	f := r.FaultBaseline
	sufficiency := "sufficient"
	if !f.Current.Sufficient {
		sufficiency = "insufficient"
	}
	row.FaultExplanation = fmt.Sprintf("Current %d-day fault window had %d of %d days sampled (%s): %d recurrent, %d isolated, %d baseline-only and %d insufficient-history fault types across %d reports (%d duplicates) against a %d-day baseline.",
		f.Current.Days, f.Current.SampledDays, f.Current.Days, sufficiency, f.RecurrentTypes, f.IsolatedTypes, f.BaselineOnlyTypes,
		f.InsufficientHistoryTypes, f.CurrentReports, f.DuplicateReports, f.Baseline.Days)
	if f.Current.Days == 0 {
		row.FaultExplanation = "No fault window recorded."
	}
	if f.ObservationNote != "" {
		row.FaultExplanation += " " + f.ObservationNote
	}
	if r.SignalCoverage != nil {
		cov := formatSignalCoverageView(*r.SignalCoverage)
		row.Coverage = &cov
	}
	if row.RiskKnown && r.Prediction != nil {
		for _, forecast := range r.Prediction.Forecasts {
			row.Forecasts = append(row.Forecasts, PredictionForecast{Category: forecast.Category,
				Risk: formatProbability(forecast.Probability), Horizon: strconv.FormatUint(uint64(forecast.HorizonHours), 10) + " hours"})
		}
	}
	return row
}

func currentPrediction(latest contracts.LatestPredictionV1, deviceURL string) *PredictionCurrent {
	now := latest.EvaluatedAt.UTC()
	current := &PredictionCurrent{EvaluatedAt: utc(now), Status: latest.CurrentHealth.Status,
		StatusLabel: statusLabels[latest.CurrentHealth.Status], UnknownReason: latest.CurrentHealth.UnknownReason,
		Record: predictionRecord(latest.Record, now, deviceURL)}
	current.RiskKnown, current.Risk, current.Horizon = riskText(latest.CurrentHealth)
	current.Expired = latest.Stale || current.Record.Expired
	reason := predictionReason(latest.CurrentHealth, latest.Record)
	modelMissing := current.UnknownReason == health.UnknownReasonModelUnavailable || current.Record.UnknownReason == health.UnknownReasonModelUnavailable
	switch {
	case modelMissing:
		// Expiry still withholds risk below, but the fix is a model, not telemetry.
		reason = health.UnknownReasonModelUnavailable
	case current.Expired || current.UnknownReason == health.UnknownReasonStaleEvidence:
		reason = health.UnknownReasonStaleEvidence
	case current.Record.UnknownReason != "":
		reason = current.Record.UnknownReason
	}
	if reason != "" {
		current.RiskKnown, current.Risk, current.Horizon = false, "Unknown", "Unknown"
		current.Status, current.StatusLabel = health.HealthStatusUnknown, unknownLabel(reason)
		current.UnknownReason = reason
		current.UnknownExplanation, current.UnknownWaiting = unknownExplanation(reason, latest.Record)
	}
	return current
}
