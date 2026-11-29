package contracts

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// LIF03 #122: methodology-versioned remaining-life estimate from a device's
// stored health-hazard trend and diagnostic outcomes. See longevity-v1.md.
const (
	LongevityEstimateRequestV1Version = "device-audit.longevity-estimate-request.v1"
	LongevityEstimateV1Version        = "device-audit.longevity-estimate.v1"
	// LongevityMethodologyV1 names the recorded methodology in
	// packages/contracts/longevity-v1.md.
	LongevityMethodologyV1 = "device-longevity.v1"
	// LongevityWindowMaxV1 bounds the trend window of one request.
	LongevityWindowMaxV1 = 180 * 24 * time.Hour
	// LongevityMaxRecordsV1 bounds the prediction records one estimate reads.
	LongevityMaxRecordsV1 = 4096
	// LongevityMinPointsV1 is the fewest known-health points a trend needs.
	LongevityMinPointsV1 = 3
	// LongevityMinSpanHoursV1 is the shortest trend span, first to last point.
	LongevityMinSpanHoursV1 = 72.0
	// LongevityMaxGapFractionV1: no gap between consecutive points may exceed
	// this share of the span.
	LongevityMaxGapFractionV1 = 0.5
	// LongevityMaxResidualRatioV1: the residual standard deviation of the
	// hazard fit may not exceed this multiple of the mean hazard.
	LongevityMaxResidualRatioV1 = 1.0
	// LongevityParameterSpreadV1 is the number of standard errors applied to
	// each fitted parameter for the bounds.
	LongevityParameterSpreadV1 = 2.0
	// Survival quantiles of the lower bound, point and upper bound.
	LongevityLowerQuantileV1 = 0.1
	LongevityPointQuantileV1 = 0.5
	LongevityUpperQuantileV1 = 0.9
	// LongevityNominalCoverageV1 is the nominal coverage of the bounds under
	// the model's own assumptions. It is not an empirically calibrated
	// probability.
	LongevityNominalCoverageV1 = LongevityUpperQuantileV1 - LongevityLowerQuantileV1
	// LongevityHoursPerMonthV1 fixes the month as 365.25 * 24 / 12 hours.
	LongevityHoursPerMonthV1 = 730.5
	// LongevityToleranceV1 is the relative tolerance between a hand
	// calculation and the evaluator: |a-e| <= tol*max(1,|e|).
	LongevityToleranceV1 = 1e-9
)

// Output statuses.
const (
	LongevityStatusComplete        = "complete"
	LongevityStatusHorizonLimited  = "horizon_limited"
	LongevityStatusInsufficient    = "insufficient_evidence"
	LongevityHazardUnitPerHour     = "per_hour"
	LongevityHazardSlopeUnit       = "per_hour_per_hour"
	LongevityRemainingLifeUnitHour = "hour"
)

// Insufficient-evidence reasons. Each forces null outputs.
const (
	LongevityReasonMethodologyMismatch  = "methodology_incompatible"
	LongevityReasonHistoryExceedsBound  = "history_exceeds_bound"
	LongevityReasonPointsInsufficient   = "trend_points_insufficient"
	LongevityReasonSpanInsufficient     = "trend_span_insufficient"
	LongevityReasonGapExceedsBound      = "trend_gap_exceeds_bound"
	LongevityReasonTrendInconsistent    = "trend_inconsistent"
	LongevityReasonModelChanged         = "model_changed_in_window"
	LongevityReasonProbabilitySaturated = "probability_saturated"
	LongevityReasonLatestNotCurrent     = "latest_prediction_not_current"
	LongevityReasonDiagnosticMissing    = "diagnostic_corroboration_missing"
)

// LongevityRejection is a refusal. A refused request yields no estimate.
type LongevityRejection string

func (r LongevityRejection) Error() string { return string(r) }

const LongevityRejectionInvalidRequest LongevityRejection = "invalid_request"

// LongevityEstimateRequestV1 names one device and the half-open trend window
// [window_start, window_end). The controller reads the stored evidence; the
// caller never supplies it.
type LongevityEstimateRequestV1 struct {
	SchemaVersion      string    `json:"schema_version"`
	MethodologyVersion string    `json:"methodology_version"`
	DeviceID           string    `json:"device_id"`
	WindowStart        time.Time `json:"window_start"`
	WindowEnd          time.Time `json:"window_end"`
}

func (r *LongevityEstimateRequestV1) UnmarshalJSON(data []byte) error {
	type alias LongevityEstimateRequestV1
	var decoded alias
	if err := decodeLifecycleObject(data, &decoded, nil, "schema_version", "methodology_version", "device_id", "window_start", "window_end"); err != nil {
		return err
	}
	*r = LongevityEstimateRequestV1(decoded)
	return nil
}

// Validate refuses malformed requests. A methodology version other than v1 is
// well formed and yields methodology_incompatible.
func (r LongevityEstimateRequestV1) Validate() error {
	if r.SchemaVersion != LongevityEstimateRequestV1Version || !sustainabilityTokenPattern.MatchString(r.MethodologyVersion) ||
		!opaqueIDPattern.MatchString(r.DeviceID) || r.WindowStart.IsZero() || !r.WindowStart.Before(r.WindowEnd) ||
		r.WindowEnd.Sub(r.WindowStart) > LongevityWindowMaxV1 {
		return LongevityRejectionInvalidRequest
	}
	return nil
}

// LongevityIntervalV1 is a point estimate with its lower and upper bound.
// Point and High are null when the estimate exceeds the supported horizon.
type LongevityIntervalV1 struct {
	Low   float64  `json:"low"`
	Point *float64 `json:"point"`
	High  *float64 `json:"high"`
}

// LongevityModelV1 identifies the one prediction model the trend came from.
type LongevityModelV1 struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// LongevityTrendV1 summarises the hazard trend the estimate used. Hazards are
// per hour; t is hours relative to the reference time (the last point), so
// every observed t is <= 0.
type LongevityTrendV1 struct {
	RecordsRead      int               `json:"records_read"`
	UnknownRecords   int               `json:"unknown_records"`
	PointsUsed       int               `json:"points_used"`
	FirstAsOf        *time.Time        `json:"first_as_of"`
	ReferenceTime    *time.Time        `json:"reference_time"`
	SpanHours        float64           `json:"span_hours"`
	MaxGapHours      float64           `json:"max_gap_hours"`
	Model            *LongevityModelV1 `json:"model"`
	HazardUnit       string            `json:"hazard_unit"`
	HazardSlopeUnit  string            `json:"hazard_slope_unit"`
	MeanHazard       *float64          `json:"mean_hazard"`
	HazardIntercept  *float64          `json:"hazard_intercept"`
	HazardSlope      *float64          `json:"hazard_slope"`
	ResidualStdDev   *float64          `json:"residual_std_dev"`
	InterceptStdErr  *float64          `json:"intercept_std_err"`
	SlopeStdErr      *float64          `json:"slope_std_err"`
	LatestHorizonHrs *uint32           `json:"latest_horizon_hours"`
	LatestStatus     *string           `json:"latest_health_status"`
}

// LongevityDiagnosticsV1 counts the device's diagnostic assignments that
// reached a terminal state inside the window. Probe content is not read.
type LongevityDiagnosticsV1 struct {
	Succeeded int `json:"succeeded"`
	Other     int `json:"other_terminal"`
}

// LongevityEstimateV1 is the answer. Remaining life is measured in hours and
// months from ReferenceTime, never as a calendar failure date.
type LongevityEstimateV1 struct {
	SchemaVersion         string                     `json:"schema_version"`
	MethodologyVersion    string                     `json:"methodology_version"`
	DeviceID              string                     `json:"device_id"`
	GeneratedAt           time.Time                  `json:"generated_at"`
	Request               LongevityEstimateRequestV1 `json:"request"`
	Status                string                     `json:"status"`
	Reasons               []string                   `json:"reasons"`
	Trend                 LongevityTrendV1           `json:"trend"`
	Diagnostics           LongevityDiagnosticsV1     `json:"diagnostics"`
	SupportedHorizonHours *float64                   `json:"supported_horizon_hours"`
	RemainingLifeUnit     string                     `json:"remaining_life_unit"`
	RemainingLifeHours    *LongevityIntervalV1       `json:"remaining_life_hours"`
	RemainingLifeMonths   *LongevityIntervalV1       `json:"remaining_life_months"`
	NominalCoverage       *float64                   `json:"nominal_coverage"`
}

func finiteNonnegative(values ...float64) bool {
	for _, v := range values {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return false
		}
	}
	return true
}

func longevityClose(a, e float64) bool {
	return math.Abs(a-e) <= LongevityToleranceV1*math.Max(1, math.Abs(e))
}

// Validate checks the output state rules: null outputs exactly when
// insufficient, ordered bounds within the supported horizon, a null point and
// upper bound only when horizon_limited, and months that follow from hours.
func (e LongevityEstimateV1) Validate() error {
	if e.SchemaVersion != LongevityEstimateV1Version || e.MethodologyVersion != LongevityMethodologyV1 || e.GeneratedAt.IsZero() ||
		e.DeviceID != e.Request.DeviceID || e.Request.Validate() != nil || e.Reasons == nil || !sort.StringsAreSorted(e.Reasons) ||
		e.RemainingLifeUnit != LongevityRemainingLifeUnitHour || e.Trend.HazardUnit != LongevityHazardUnitPerHour ||
		e.Trend.HazardSlopeUnit != LongevityHazardSlopeUnit || e.Diagnostics.Succeeded < 0 || e.Diagnostics.Other < 0 {
		return fmt.Errorf("invalid longevity estimate header")
	}
	none := e.RemainingLifeHours == nil && e.RemainingLifeMonths == nil && e.SupportedHorizonHours == nil && e.NominalCoverage == nil
	all := e.RemainingLifeHours != nil && e.RemainingLifeMonths != nil && e.SupportedHorizonHours != nil && e.NominalCoverage != nil
	switch e.Status {
	case LongevityStatusInsufficient:
		if !none || len(e.Reasons) == 0 {
			return fmt.Errorf("insufficient_evidence requires reasons and null outputs")
		}
		return nil
	case LongevityStatusComplete, LongevityStatusHorizonLimited:
		if !all || len(e.Reasons) != 0 || e.Trend.Model == nil || e.Trend.ReferenceTime == nil || e.Trend.PointsUsed < LongevityMinPointsV1 {
			return fmt.Errorf("%s requires every output, a model, a reference time and no reasons", e.Status)
		}
	default:
		return fmt.Errorf("invalid longevity status")
	}
	if *e.NominalCoverage != LongevityNominalCoverageV1 {
		return fmt.Errorf("nominal coverage must be %v", LongevityNominalCoverageV1)
	}
	h, m, horizon := *e.RemainingLifeHours, *e.RemainingLifeMonths, *e.SupportedHorizonHours
	if !finiteNonnegative(h.Low, horizon) || horizon == 0 || h.Low > horizon {
		return fmt.Errorf("remaining life lower bound must be finite and within the supported horizon")
	}
	if e.Status == LongevityStatusComplete {
		if h.Point == nil || h.High == nil || !finiteNonnegative(*h.Point, *h.High) || h.Low > *h.Point || *h.Point > *h.High || *h.High > horizon {
			return fmt.Errorf("complete remaining life must be ordered and within the supported horizon")
		}
	} else if h.Point != nil || h.High != nil {
		return fmt.Errorf("horizon_limited remaining life has only a lower bound")
	}
	if !longevityClose(m.Low, h.Low/LongevityHoursPerMonthV1) || (m.Point == nil) != (h.Point == nil) || (m.High == nil) != (h.High == nil) ||
		(m.Point != nil && !longevityClose(*m.Point, *h.Point/LongevityHoursPerMonthV1)) ||
		(m.High != nil && !longevityClose(*m.High, *h.High/LongevityHoursPerMonthV1)) {
		return fmt.Errorf("remaining life months must equal hours / %v", LongevityHoursPerMonthV1)
	}
	return nil
}

// LifecycleV2 projects the estimate onto lifecycle v2 LongevityV2. Only a
// complete estimate maps to complete; lifecycle v2 cannot express a lower
// bound alone, so horizon_limited maps to insufficient_evidence.
func (e LongevityEstimateV1) LifecycleV2() LongevityV2 {
	out := LongevityV2{Status: "insufficient_evidence"}
	if e.Status != LongevityStatusComplete {
		return out
	}
	p := func(v float64) *float64 { return &v }
	m := *e.RemainingLifeMonths
	out.Status = "complete"
	out.RemainingMonths, out.LowerBoundMonths, out.UpperBoundMonths = p(*m.Point), p(m.Low), p(*m.High)
	out.ConfidenceProbability = p(*e.NominalCoverage)
	return out
}
