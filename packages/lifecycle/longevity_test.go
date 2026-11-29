package lifecycle

import (
	"errors"
	"math"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

var longevityNow = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

const longevityDevice = "device:longevity-a"

func longevityRequest() contracts.LongevityEstimateRequestV1 {
	return contracts.LongevityEstimateRequestV1{SchemaVersion: contracts.LongevityEstimateRequestV1Version,
		MethodologyVersion: contracts.LongevityMethodologyV1, DeviceID: longevityDevice,
		WindowStart: longevityNow.Add(-30 * 24 * time.Hour), WindowEnd: longevityNow}
}

// record is a known-health record whose probability encodes the given
// constant hazard (per hour) over horizon hours, offset hours before the
// reference time (longevityNow - 1h).
func record(id uint64, offsetHours, hazard float64, horizon uint32, status string) contracts.PredictionHistoryRecordV1 {
	asOf := longevityNow.Add(-time.Hour).Add(-time.Duration(offsetHours * float64(time.Hour)))
	expires := asOf.Add(time.Duration(horizon) * time.Hour)
	p := -math.Expm1(-hazard * float64(horizon))
	return contracts.PredictionHistoryRecordV1{ID: id, AsOf: asOf, ExpiresAt: &expires,
		ModelProvenance: &contracts.PredictionModelProvenanceV1{Version: "baseline.v1", SHA256: strings.Repeat("a", 64)},
		Health:          contracts.HealthV2{Status: status, Probability: &p, ProbabilityUnit: "probability", HorizonHours: &horizon}}
}

func unknownRecord(id uint64, offsetHours float64) contracts.PredictionHistoryRecordV1 {
	return contracts.PredictionHistoryRecordV1{ID: id, AsOf: longevityNow.Add(-time.Hour).Add(-time.Duration(offsetHours * float64(time.Hour))),
		Health: contracts.HealthV2{Status: "unknown", ProbabilityUnit: "probability", UnknownReason: "stale_evidence"}}
}

func estimate(t *testing.T, records []contracts.PredictionHistoryRecordV1, succeeded int) contracts.LongevityEstimateV1 {
	t.Helper()
	out, err := EstimateLongevity(LongevityInput{Request: longevityRequest(), Records: records,
		Diagnostics: contracts.LongevityDiagnosticsV1{Succeeded: succeeded}, Now: longevityNow})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func near(t *testing.T, name string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > contracts.LongevityToleranceV1*math.Max(1, math.Abs(want)) {
		t.Fatalf("%s = %.15g, hand calculation %.15g", name, got, want)
	}
}

// Reference case 1: a constant hazard of 0.01 per hour. The fit is exact, so
// the standard errors are zero and T_q = -ln(1-q) / 0.01.
func TestLongevityConstantHazardReference(t *testing.T) {
	out := estimate(t, []contracts.PredictionHistoryRecordV1{
		record(1, 96, 0.01, 168, "healthy"), record(2, 48, 0.01, 168, "healthy"), record(3, 0, 0.01, 168, "healthy")}, 0)
	if out.Status != contracts.LongevityStatusComplete {
		t.Fatalf("status %s %v", out.Status, out.Reasons)
	}
	h := out.RemainingLifeHours
	near(t, "low", h.Low, -math.Log(0.9)/0.01)
	near(t, "point", *h.Point, math.Ln2/0.01)
	near(t, "high", *h.High, math.Log(10)/0.01)
	near(t, "supported horizon", *out.SupportedHorizonHours, 96+168)
	near(t, "point months", *out.RemainingLifeMonths.Point, math.Ln2/0.01/730.5)
	if *out.NominalCoverage != 0.8 || out.Trend.PointsUsed != 3 || !out.Trend.ReferenceTime.Equal(longevityNow.Add(-time.Hour)) {
		t.Fatalf("trend %+v", out.Trend)
	}
	v2 := out.LifecycleV2()
	if v2.Status != "complete" || *v2.RemainingMonths != *out.RemainingLifeMonths.Point || *v2.ConfidenceProbability != 0.8 {
		t.Fatalf("lifecycle v2 projection %+v", v2)
	}
}

// Reference case 2: hazard rising linearly 0.01, 0.02, 0.03 per hour at
// t = -96, -48, 0, so a = 0.03 and b = 0.01/48. T_q solves
// a*T + b*T^2/2 = -ln(1-q), T = (-a + sqrt(a^2 + 2*b*c)) / b.
func TestLongevityRisingHazardReference(t *testing.T) {
	records := []contracts.PredictionHistoryRecordV1{
		record(1, 96, 0.01, 168, "degraded"), record(2, 48, 0.02, 168, "degraded"), record(3, 0, 0.03, 168, "degraded")}
	if out := estimate(t, records, 0); out.Status != contracts.LongevityStatusInsufficient ||
		!reflect.DeepEqual(out.Reasons, []string{contracts.LongevityReasonDiagnosticMissing}) || out.RemainingLifeHours != nil {
		t.Fatalf("at-risk trend without a completed diagnostic: %s %v", out.Status, out.Reasons)
	}
	out := estimate(t, records, 1)
	if out.Status != contracts.LongevityStatusComplete {
		t.Fatalf("status %s %v", out.Status, out.Reasons)
	}
	a, b := 0.03, 0.01/48
	solve := func(q float64) float64 { c := -math.Log(1 - q); return (-a + math.Sqrt(a*a+2*b*c)) / b }
	near(t, "intercept", *out.Trend.HazardIntercept, a)
	near(t, "slope", *out.Trend.HazardSlope, b)
	near(t, "low", out.RemainingLifeHours.Low, solve(0.1))
	near(t, "point", *out.RemainingLifeHours.Point, solve(0.5))
	near(t, "high", *out.RemainingLifeHours.High, solve(0.9))
}

// A healthy, low hazard extrapolates past span + horizon. Only the lower
// bound is reported, and lifecycle v2 receives insufficient_evidence.
func TestLongevityHorizonLimited(t *testing.T) {
	out := estimate(t, []contracts.PredictionHistoryRecordV1{
		record(1, 96, 0.003, 168, "healthy"), record(2, 48, 0.003, 168, "healthy"), record(3, 0, 0.003, 168, "healthy")}, 0)
	if out.Status != contracts.LongevityStatusHorizonLimited || out.RemainingLifeHours.Point != nil || out.RemainingLifeHours.High != nil ||
		out.RemainingLifeMonths.Point != nil || out.RemainingLifeMonths.High != nil {
		t.Fatalf("horizon limited: %+v", out)
	}
	near(t, "low", out.RemainingLifeHours.Low, -math.Log(0.9)/0.003)
	if out.RemainingLifeHours.Low > *out.SupportedHorizonHours {
		t.Fatal("lower bound beyond supported horizon")
	}
	if v2 := out.LifecycleV2(); v2.Status != "insufficient_evidence" || v2.RemainingMonths != nil {
		t.Fatalf("projection %+v", v2)
	}
	// Zero hazard never reaches any quantile: the lower bound is the horizon itself.
	zero := estimate(t, []contracts.PredictionHistoryRecordV1{
		record(1, 96, 0, 168, "healthy"), record(2, 48, 0, 168, "healthy"), record(3, 0, 0, 168, "healthy")}, 0)
	if zero.Status != contracts.LongevityStatusHorizonLimited || zero.RemainingLifeHours.Low != *zero.SupportedHorizonHours {
		t.Fatalf("zero hazard: %+v", zero.RemainingLifeHours)
	}
}

func TestLongevitySparseAndContradictoryHistories(t *testing.T) {
	ok := func() []contracts.PredictionHistoryRecordV1 {
		return []contracts.PredictionHistoryRecordV1{record(1, 96, 0.01, 168, "healthy"), record(2, 48, 0.01, 168, "healthy"), record(3, 0, 0.01, 168, "healthy")}
	}
	saturated := ok()
	one := 1.0
	saturated[1].Health.Probability = &one
	otherModel := ok()
	otherModel[0].ModelProvenance = &contracts.PredictionModelProvenanceV1{Version: "baseline.v0", SHA256: strings.Repeat("b", 64)}
	expired := ok()
	gone := longevityNow.Add(-time.Minute)
	expired[2].ExpiresAt = &gone
	cases := map[string]struct {
		records []contracts.PredictionHistoryRecordV1
		want    []string
	}{
		"empty":             {nil, []string{contracts.LongevityReasonPointsInsufficient}},
		"two points":        {ok()[1:], []string{contracts.LongevityReasonPointsInsufficient}},
		"only unknown":      {[]contracts.PredictionHistoryRecordV1{unknownRecord(1, 96), unknownRecord(2, 48), unknownRecord(3, 0)}, []string{contracts.LongevityReasonLatestNotCurrent, contracts.LongevityReasonPointsInsufficient}},
		"short span":        {[]contracts.PredictionHistoryRecordV1{record(1, 48, 0.01, 168, "healthy"), record(2, 24, 0.01, 168, "healthy"), record(3, 0, 0.01, 168, "healthy")}, []string{contracts.LongevityReasonSpanInsufficient}},
		"gap":               {[]contracts.PredictionHistoryRecordV1{record(1, 200, 0.01, 168, "healthy"), record(2, 10, 0.01, 168, "healthy"), record(3, 0, 0.01, 168, "healthy")}, []string{contracts.LongevityReasonGapExceedsBound}},
		"newest unknown":    {append(ok(), unknownRecord(4, -0.5)), []string{contracts.LongevityReasonLatestNotCurrent}},
		"newest expired":    {expired, []string{contracts.LongevityReasonLatestNotCurrent}},
		"model changed":     {otherModel, []string{contracts.LongevityReasonModelChanged}},
		"saturated":         {saturated, []string{contracts.LongevityReasonProbabilitySaturated}},
		"noisy":             {[]contracts.PredictionHistoryRecordV1{record(1, 96, 0.001, 168, "healthy"), record(2, 48, 0.1, 168, "healthy"), record(3, 0, 0.001, 168, "healthy")}, []string{contracts.LongevityReasonTrendInconsistent}},
		"critical, no dx":   {[]contracts.PredictionHistoryRecordV1{record(1, 96, 0.01, 168, "healthy"), record(2, 48, 0.01, 168, "healthy"), record(3, 0, 0.01, 168, "critical")}, []string{contracts.LongevityReasonDiagnosticMissing}},
		"unknown in middle": {append(ok(), unknownRecord(4, 30)), nil},
	}
	for name, c := range cases {
		out := estimate(t, c.records, 0)
		if c.want == nil {
			if out.Status != contracts.LongevityStatusComplete || out.Trend.UnknownRecords != 1 {
				t.Fatalf("%s: %s %v", name, out.Status, out.Reasons)
			}
			continue
		}
		if out.Status != contracts.LongevityStatusInsufficient || !reflect.DeepEqual(out.Reasons, c.want) ||
			out.RemainingLifeHours != nil || out.RemainingLifeMonths != nil || out.SupportedHorizonHours != nil || out.NominalCoverage != nil {
			t.Fatalf("%s: %s %v (want %v)", name, out.Status, out.Reasons, c.want)
		}
		if v2 := out.LifecycleV2(); v2.Status != "insufficient_evidence" || v2.RemainingMonths != nil {
			t.Fatalf("%s: projection %+v", name, v2)
		}
	}

	mismatch := longevityRequest()
	mismatch.MethodologyVersion = "device-longevity.v2"
	out, err := EstimateLongevity(LongevityInput{Request: mismatch, Records: ok(), Now: longevityNow})
	if err != nil || !reflect.DeepEqual(out.Reasons, []string{contracts.LongevityReasonMethodologyMismatch}) {
		t.Fatalf("methodology mismatch: %v %v", out.Reasons, err)
	}
	out, err = EstimateLongevity(LongevityInput{Request: longevityRequest(), Records: ok(), Truncated: true, Now: longevityNow})
	if err != nil || !reflect.DeepEqual(out.Reasons, []string{contracts.LongevityReasonHistoryExceedsBound}) {
		t.Fatalf("truncated: %v %v", out.Reasons, err)
	}
}

func TestLongevityRefusals(t *testing.T) {
	bad := map[string]func(*contracts.LongevityEstimateRequestV1){
		"schema":      func(r *contracts.LongevityEstimateRequestV1) { r.SchemaVersion = "x" },
		"device":      func(r *contracts.LongevityEstimateRequestV1) { r.DeviceID = "" },
		"reversed":    func(r *contracts.LongevityEstimateRequestV1) { r.WindowEnd = r.WindowStart },
		"too long":    func(r *contracts.LongevityEstimateRequestV1) { r.WindowStart = r.WindowEnd.Add(-181 * 24 * time.Hour) },
		"methodology": func(r *contracts.LongevityEstimateRequestV1) { r.MethodologyVersion = "Not A Token" },
		"zero start":  func(r *contracts.LongevityEstimateRequestV1) { r.WindowStart = time.Time{} },
	}
	for name, mutate := range bad {
		r := longevityRequest()
		mutate(&r)
		if _, err := EstimateLongevity(LongevityInput{Request: r, Now: longevityNow}); !errors.Is(err, contracts.LongevityRejectionInvalidRequest) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := EstimateLongevity(LongevityInput{Request: longevityRequest()}); err == nil {
		t.Fatal("missing evaluation time accepted")
	}
	outside := record(1, 24*40, 0.01, 168, "healthy")
	if _, err := EstimateLongevity(LongevityInput{Request: longevityRequest(), Records: []contracts.PredictionHistoryRecordV1{outside}, Now: longevityNow}); err == nil {
		t.Fatal("record outside the window accepted")
	}
}

// The same evidence in any order gives the identical estimate.
func TestLongevityReproducible(t *testing.T) {
	var records []contracts.PredictionHistoryRecordV1
	for i := range 40 {
		records = append(records, record(uint64(i+1), float64(39-i)*12, 0.004+0.0001*float64(i%7)+0.00005*float64(i), 168, "healthy"))
	}
	want := estimate(t, records, 2)
	if want.Status == contracts.LongevityStatusInsufficient {
		t.Fatalf("reference series insufficient: %v", want.Reasons)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 20 {
		shuffled := append([]contracts.PredictionHistoryRecordV1{}, records...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if got := estimate(t, shuffled, 2); !reflect.DeepEqual(got, want) {
			t.Fatal("estimate depends on record order")
		}
	}
}

func TestLongevityQuantile(t *testing.T) {
	if !math.IsInf(LongevityQuantileHours(0, 0, 0.5), 1) || !math.IsInf(LongevityQuantileHours(0.01, -0.01, 0.5), 1) {
		t.Fatal("a hazard that never accumulates must not reach the quantile")
	}
	// Falling hazard 0.01 - 1e-5 t accumulates at most 0.01^2 / (2e-5) = 5 > ln 2.
	a, b := 0.01, -1e-5
	got := LongevityQuantileHours(a, b, 0.5)
	near(t, "falling hazard", a*got+b*got*got/2, math.Ln2)
}

func TestLongevityEstimateValidateRejectsTampering(t *testing.T) {
	good := estimate(t, []contracts.PredictionHistoryRecordV1{
		record(1, 96, 0.01, 168, "healthy"), record(2, 48, 0.01, 168, "healthy"), record(3, 0, 0.01, 168, "healthy")}, 0)
	mutations := map[string]func(*contracts.LongevityEstimateV1){
		"point beyond high": func(e *contracts.LongevityEstimateV1) {
			v := *e.RemainingLifeHours.High + 1
			e.RemainingLifeHours.Point = &v
		},
		"beyond horizon": func(e *contracts.LongevityEstimateV1) {
			v := *e.SupportedHorizonHours + 1
			e.RemainingLifeHours.High = &v
		},
		"months disagree":      func(e *contracts.LongevityEstimateV1) { e.RemainingLifeMonths.Low++ },
		"coverage claim":       func(e *contracts.LongevityEstimateV1) { v := 0.95; e.NominalCoverage = &v },
		"reasons with output":  func(e *contracts.LongevityEstimateV1) { e.Reasons = []string{"x"} },
		"insufficient values":  func(e *contracts.LongevityEstimateV1) { e.Status = contracts.LongevityStatusInsufficient },
		"limited with a point": func(e *contracts.LongevityEstimateV1) { e.Status = contracts.LongevityStatusHorizonLimited },
	}
	for name, mutate := range mutations {
		e := good
		h, m := *good.RemainingLifeHours, *good.RemainingLifeMonths
		e.RemainingLifeHours, e.RemainingLifeMonths = &h, &m
		mutate(&e)
		if e.Validate() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
