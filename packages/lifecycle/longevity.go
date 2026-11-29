package lifecycle

import (
	"errors"
	"math"
	"sort"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// LongevityInput is everything one device-longevity.v1 estimate may use. The
// evaluator never reads a clock, store or network.
type LongevityInput struct {
	Request contracts.LongevityEstimateRequestV1
	// Records are the device's stored prediction history records with
	// window_start <= as_of < window_end, already integrity-checked.
	Records []contracts.PredictionHistoryRecordV1
	// Truncated is set when the window held more than LongevityMaxRecordsV1 records.
	Truncated   bool
	Diagnostics contracts.LongevityDiagnosticsV1
	Now         time.Time
}

type hazardPoint struct {
	t, hazard float64
}

// EstimateLongevity applies device-longevity.v1 (packages/contracts/longevity-v1.md).
//
// Each known-health record gives a constant hazard over its horizon,
// lambda = -ln(1 - p) / horizon_hours. An ordinary least-squares line
// lambda(t) = a + b*t is fitted with t in hours relative to the newest point.
// Remaining life T at survival quantile q solves the cumulative hazard
// a*T + b*T^2/2 = -ln(1 - q), with the hazard floored at zero. The lower bound
// uses q = 0.1 with both parameters raised by two standard errors, the point
// q = 0.5 with the fit, and the upper bound q = 0.9 with both lowered. Nothing
// beyond the supported horizon (trend span plus the newest prediction's
// horizon) is reported: past it, only a lower bound is given.
//
// Sparse, contradictory, saturated or stale histories yield
// insufficient_evidence with null outputs. A malformed request is refused.
func EstimateLongevity(in LongevityInput) (contracts.LongevityEstimateV1, error) {
	if err := in.Request.Validate(); err != nil {
		return contracts.LongevityEstimateV1{}, err
	}
	if in.Now.IsZero() || in.Diagnostics.Succeeded < 0 || in.Diagnostics.Other < 0 {
		return contracts.LongevityEstimateV1{}, errors.New("lifecycle: evaluation time and diagnostic counts are required")
	}
	now := in.Now.UTC()
	out := contracts.LongevityEstimateV1{
		SchemaVersion: contracts.LongevityEstimateV1Version, MethodologyVersion: contracts.LongevityMethodologyV1,
		DeviceID: in.Request.DeviceID, GeneratedAt: now, Request: in.Request, Reasons: []string{},
		Diagnostics: in.Diagnostics, RemainingLifeUnit: contracts.LongevityRemainingLifeUnitHour,
		Trend: contracts.LongevityTrendV1{RecordsRead: len(in.Records), HazardUnit: contracts.LongevityHazardUnitPerHour,
			HazardSlopeUnit: contracts.LongevityHazardSlopeUnit},
	}
	reasons := map[string]bool{}
	finish := func() (contracts.LongevityEstimateV1, error) {
		for r := range reasons {
			out.Reasons = append(out.Reasons, r)
		}
		sort.Strings(out.Reasons)
		if len(out.Reasons) > 0 {
			out.Status = contracts.LongevityStatusInsufficient
			out.SupportedHorizonHours, out.RemainingLifeHours, out.RemainingLifeMonths, out.NominalCoverage = nil, nil, nil, nil
		}
		if err := out.Validate(); err != nil {
			return contracts.LongevityEstimateV1{}, err
		}
		return out, nil
	}
	if in.Request.MethodologyVersion != contracts.LongevityMethodologyV1 {
		reasons[contracts.LongevityReasonMethodologyMismatch] = true
		return finish()
	}
	if in.Truncated || len(in.Records) > contracts.LongevityMaxRecordsV1 {
		reasons[contracts.LongevityReasonHistoryExceedsBound] = true
		return finish()
	}

	records := append([]contracts.PredictionHistoryRecordV1{}, in.Records...)
	sort.SliceStable(records, func(i, j int) bool {
		if !records[i].AsOf.Equal(records[j].AsOf) {
			return records[i].AsOf.Before(records[j].AsOf)
		}
		return records[i].ID < records[j].ID
	})
	var known []contracts.PredictionHistoryRecordV1
	for _, r := range records {
		if r.AsOf.Before(in.Request.WindowStart) || !r.AsOf.Before(in.Request.WindowEnd) {
			return contracts.LongevityEstimateV1{}, errors.New("lifecycle: record outside the requested window")
		}
		if r.Health.Status == "unknown" || r.Health.Probability == nil || r.Health.HorizonHours == nil || *r.Health.HorizonHours == 0 || r.ModelProvenance == nil {
			out.Trend.UnknownRecords++
			continue
		}
		known = append(known, r)
	}
	out.Trend.PointsUsed = len(known)
	if len(records) > 0 {
		// The newest record must be a known prediction that has not expired:
		// a trend is never extrapolated from evidence that is no longer current.
		last := records[len(records)-1]
		if last.Health.Status == "unknown" || last.ExpiresAt == nil || !now.Before(*last.ExpiresAt) {
			reasons[contracts.LongevityReasonLatestNotCurrent] = true
		}
	}
	if len(known) < contracts.LongevityMinPointsV1 {
		reasons[contracts.LongevityReasonPointsInsufficient] = true
		return finish()
	}

	latest := known[len(known)-1]
	reference, first := latest.AsOf.UTC(), known[0].AsOf.UTC()
	status, horizon := latest.Health.Status, *latest.Health.HorizonHours
	out.Trend.FirstAsOf, out.Trend.ReferenceTime = &first, &reference
	out.Trend.LatestStatus, out.Trend.LatestHorizonHrs = &status, &horizon
	out.Trend.Model = &contracts.LongevityModelV1{Version: latest.ModelProvenance.Version, SHA256: latest.ModelProvenance.SHA256}
	points := make([]hazardPoint, 0, len(known))
	for i, r := range known {
		if r.ModelProvenance.Version != out.Trend.Model.Version || r.ModelProvenance.SHA256 != out.Trend.Model.SHA256 {
			reasons[contracts.LongevityReasonModelChanged] = true
		}
		p := *r.Health.Probability
		if p >= 1 {
			reasons[contracts.LongevityReasonProbabilitySaturated] = true
			continue
		}
		t := r.AsOf.Sub(latest.AsOf).Hours()
		if i > 0 {
			out.Trend.MaxGapHours = math.Max(out.Trend.MaxGapHours, r.AsOf.Sub(known[i-1].AsOf).Hours())
		}
		points = append(points, hazardPoint{t: t, hazard: -math.Log1p(-p) / float64(*r.Health.HorizonHours)})
	}
	out.Trend.SpanHours = reference.Sub(first).Hours()
	if out.Trend.SpanHours < contracts.LongevityMinSpanHoursV1 {
		reasons[contracts.LongevityReasonSpanInsufficient] = true
	} else if out.Trend.MaxGapHours > contracts.LongevityMaxGapFractionV1*out.Trend.SpanHours {
		reasons[contracts.LongevityReasonGapExceedsBound] = true
	}
	if len(reasons) > 0 {
		return finish()
	}

	fit := fitHazard(points)
	out.Trend.MeanHazard, out.Trend.HazardIntercept, out.Trend.HazardSlope = &fit.mean, &fit.a, &fit.b
	out.Trend.ResidualStdDev, out.Trend.InterceptStdErr, out.Trend.SlopeStdErr = &fit.s, &fit.seA, &fit.seB
	if fit.s > contracts.LongevityMaxResidualRatioV1*fit.mean {
		reasons[contracts.LongevityReasonTrendInconsistent] = true
	}
	k := contracts.LongevityParameterSpreadV1
	// An at-risk or significantly rising hazard is only used when a bounded
	// diagnostic completed in the window, as in lifecycle-policy.v1.
	if (status != "healthy" || fit.b-k*fit.seB > 0) && in.Diagnostics.Succeeded == 0 {
		reasons[contracts.LongevityReasonDiagnosticMissing] = true
	}
	if len(reasons) > 0 {
		return finish()
	}

	supported := out.Trend.SpanHours + float64(horizon)
	low := LongevityQuantileHours(math.Max(0, fit.a+k*fit.seA), fit.b+k*fit.seB, contracts.LongevityLowerQuantileV1)
	point := LongevityQuantileHours(math.Max(0, fit.a), fit.b, contracts.LongevityPointQuantileV1)
	high := LongevityQuantileHours(math.Max(0, fit.a-k*fit.seA), fit.b-k*fit.seB, contracts.LongevityUpperQuantileV1)
	coverage := contracts.LongevityNominalCoverageV1
	out.SupportedHorizonHours, out.NominalCoverage = &supported, &coverage
	months := func(v float64) *float64 { m := v / contracts.LongevityHoursPerMonthV1; return &m }
	if high <= supported {
		out.Status = contracts.LongevityStatusComplete
		out.RemainingLifeHours = &contracts.LongevityIntervalV1{Low: low, Point: &point, High: &high}
		out.RemainingLifeMonths = &contracts.LongevityIntervalV1{Low: *months(low), Point: months(point), High: months(high)}
	} else {
		lower := math.Min(low, supported)
		out.Status = contracts.LongevityStatusHorizonLimited
		out.RemainingLifeHours = &contracts.LongevityIntervalV1{Low: lower}
		out.RemainingLifeMonths = &contracts.LongevityIntervalV1{Low: *months(lower)}
	}
	return finish()
}

// LongevityQuantileHours solves a*T + b*T^2/2 = -ln(1 - q) for the smallest
// T >= 0, with the hazard a + b*t floored at zero. It returns +Inf when the
// cumulative hazard never reaches the target. a must be >= 0.
func LongevityQuantileHours(a, b, q float64) float64 {
	c := -math.Log1p(-q)
	d := a*a + 2*b*c
	if d < 0 {
		return math.Inf(1)
	}
	den := a + math.Sqrt(d)
	if den <= 0 {
		return math.Inf(1)
	}
	return 2 * c / den
}

type hazardFit struct {
	mean, a, b, s, seA, seB float64
}

// fitHazard is ordinary least squares of hazard on t. The caller guarantees at
// least three points with distinct first and last t.
func fitHazard(points []hazardPoint) hazardFit {
	n := float64(len(points))
	var tMean, hMean float64
	for _, p := range points {
		tMean += p.t
		hMean += p.hazard
	}
	tMean, hMean = tMean/n, hMean/n
	var sxx, sxy float64
	for _, p := range points {
		sxx += (p.t - tMean) * (p.t - tMean)
		sxy += (p.t - tMean) * (p.hazard - hMean)
	}
	b := sxy / sxx
	a := hMean - b*tMean
	var ssr float64
	for _, p := range points {
		r := p.hazard - (a + b*p.t)
		ssr += r * r
	}
	s := math.Sqrt(ssr / (n - 2))
	return hazardFit{mean: hMean, a: a, b: b, s: s, seA: s * math.Sqrt(1/n+tMean*tMean/sxx), seB: s / math.Sqrt(sxx)}
}
