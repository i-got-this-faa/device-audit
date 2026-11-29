package contracts

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"time"
)

// LIF02 #121: methodology-versioned sustainability assessment. The factor set
// is operator-supplied and cites a source for every factor; the controller
// never ships or invents a factor.
const (
	SustainabilityFactorSetV1Version         = "device-audit.sustainability-factors.v1"
	SustainabilityAssessmentRequestV1Version = "device-audit.sustainability-assessment-request.v1"
	SustainabilityAssessmentV1Version        = "device-audit.sustainability-assessment.v1"
	// SustainabilityMethodologyV1 names the recorded methodology in
	// packages/contracts/sustainability-v1.md.
	SustainabilityMethodologyV1 = "device-sustainability.v1"
	// SustainabilityToleranceV1 is the declared relative tolerance between a
	// hand calculation and the evaluator: |a-e| <= tol*max(1,|e|).
	SustainabilityToleranceV1 = 1e-9
	// SustainabilityMaxFactorsV1 bounds one factor set.
	SustainabilityMaxFactorsV1 = 256
)

// Factor kinds and their only accepted units. A factor applies to a subject:
// device:<class>, part:<category> or grid:<region>.
const (
	FactorDeviceEmbodiedCarbon = "device_embodied_carbon"
	FactorDeviceMass           = "device_mass"
	FactorPartEmbodiedCarbon   = "part_embodied_carbon"
	FactorPartMass             = "part_mass"
	FactorGridIntensity        = "grid_carbon_intensity"

	UnitKGCO2ePerUnit = "kg_co2e_per_unit"
	UnitKGPerUnit     = "kg_per_unit"
	UnitKGCO2ePerKWh  = "kg_co2e_per_kwh"
)

var sustainabilityFactorUnits = map[string]string{
	FactorDeviceEmbodiedCarbon: UnitKGCO2ePerUnit, FactorDeviceMass: UnitKGPerUnit,
	FactorPartEmbodiedCarbon: UnitKGCO2ePerUnit, FactorPartMass: UnitKGPerUnit, FactorGridIntensity: UnitKGCO2ePerKWh,
}

var sustainabilityFactorSubject = map[string]string{
	FactorDeviceEmbodiedCarbon: "device", FactorDeviceMass: "device",
	FactorPartEmbodiedCarbon: "part", FactorPartMass: "part", FactorGridIntensity: "grid",
}

// SustainabilityFactorUnit returns the only unit a factor kind accepts.
func SustainabilityFactorUnit(kind string) string { return sustainabilityFactorUnits[kind] }

var sustainabilityTokenPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// Insufficient-evidence reasons. Each forces null outputs.
const (
	SustainabilityReasonFactorSetMissing     = "factor_set_missing"
	SustainabilityReasonMethodologyMismatch  = "methodology_incompatible"
	SustainabilityReasonFactorMissing        = "factor_missing"
	SustainabilityReasonHorizonMissing       = "horizon_missing"
	SustainabilityReasonEnergyMissing        = "energy_missing"
	SustainabilityReasonPartCategoryMissing  = "part_category_missing"
	SustainabilityReasonBaselineCarbonAbsent = "baseline_carbon_not_positive"
)

// SustainabilityRejection is a refusal. A refused request yields no assessment.
type SustainabilityRejection string

func (r SustainabilityRejection) Error() string { return string(r) }

const (
	SustainabilityRejectionInvalidRequest   SustainabilityRejection = "invalid_request"
	SustainabilityRejectionInvalidFactorSet SustainabilityRejection = "invalid_factor_set"
)

// SustainabilityIntervalV1 is a point estimate with its lower and upper bound.
type SustainabilityIntervalV1 struct {
	Low   float64 `json:"low"`
	Point float64 `json:"point"`
	High  float64 `json:"high"`
}

func (i SustainabilityIntervalV1) ordered() bool {
	for _, v := range []float64{i.Low, i.Point, i.High} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
	}
	return i.Low <= i.Point && i.Point <= i.High
}

// SustainabilityFactorV1 is one attributable factor with its uncertainty range.
type SustainabilityFactorV1 struct {
	Kind    string                   `json:"kind"`
	Subject string                   `json:"subject"`
	Unit    string                   `json:"unit"`
	Value   SustainabilityIntervalV1 `json:"value"`
	Source  string                   `json:"source"`
}

// Key identifies a factor within a set.
func (f SustainabilityFactorV1) Key() string { return f.Kind + "/" + f.Subject }

func (f SustainabilityFactorV1) Validate() error {
	unit, known := sustainabilityFactorUnits[f.Kind]
	if !known || f.Unit != unit {
		return fmt.Errorf("factor %s: unknown kind or unit %q", f.Key(), f.Unit)
	}
	prefix := sustainabilityFactorSubject[f.Kind] + ":"
	if len(f.Subject) <= len(prefix) || f.Subject[:len(prefix)] != prefix || !sustainabilityTokenPattern.MatchString(f.Subject[len(prefix):]) {
		return fmt.Errorf("factor %s: subject must be %s<token>", f.Key(), prefix)
	}
	if !f.Value.ordered() || f.Value.Low < 0 {
		return fmt.Errorf("factor %s: value must be finite, nonnegative and ordered low <= point <= high", f.Key())
	}
	if len(f.Source) < 8 || len(f.Source) > 512 {
		return fmt.Errorf("factor %s: a source citation of 8 to 512 bytes is required", f.Key())
	}
	return nil
}

// SustainabilityFactorSetV1 is an operator-recorded set of attributable factors.
type SustainabilityFactorSetV1 struct {
	SchemaVersion      string                   `json:"schema_version"`
	MethodologyVersion string                   `json:"methodology_version"`
	FactorSetVersion   string                   `json:"factor_set_version"`
	Factors            []SustainabilityFactorV1 `json:"factors"`
}

func (s *SustainabilityFactorSetV1) UnmarshalJSON(data []byte) error {
	type alias SustainabilityFactorSetV1
	var decoded alias
	if err := decodeLifecycleObject(data, &decoded, nil, "schema_version", "methodology_version", "factor_set_version", "factors"); err != nil {
		return err
	}
	*s = SustainabilityFactorSetV1(decoded)
	return nil
}

func (f *SustainabilityFactorV1) UnmarshalJSON(data []byte) error {
	type alias SustainabilityFactorV1
	var decoded alias
	if err := decodeLifecycleObject(data, &decoded, nil, "kind", "subject", "unit", "value", "source"); err != nil {
		return err
	}
	*f = SustainabilityFactorV1(decoded)
	return nil
}

func (i *SustainabilityIntervalV1) UnmarshalJSON(data []byte) error {
	type alias SustainabilityIntervalV1
	var decoded alias
	if err := decodeLifecycleObject(data, &decoded, nil, "low", "point", "high"); err != nil {
		return err
	}
	*i = SustainabilityIntervalV1(decoded)
	return nil
}

// Validate checks shape, units, ranges and uniqueness. The methodology
// version is not checked here: a set for another methodology is loaded and
// then yields methodology_incompatible, never a refusal or a guess.
func (s SustainabilityFactorSetV1) Validate() error {
	if s.SchemaVersion != SustainabilityFactorSetV1Version || !sustainabilityTokenPattern.MatchString(s.MethodologyVersion) ||
		!opaqueIDPattern.MatchString(s.FactorSetVersion) || len(s.Factors) == 0 || len(s.Factors) > SustainabilityMaxFactorsV1 {
		return SustainabilityRejectionInvalidFactorSet
	}
	seen := map[string]bool{}
	for _, f := range s.Factors {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("%w: %v", SustainabilityRejectionInvalidFactorSet, err)
		}
		if seen[f.Key()] {
			return fmt.Errorf("%w: duplicate factor %s", SustainabilityRejectionInvalidFactorSet, f.Key())
		}
		seen[f.Key()] = true
	}
	return nil
}

// SustainabilityAssessmentRequestV1 describes one device scenario. Every
// field is required; the nullable ones may be null and then yield
// insufficient_evidence.
type SustainabilityAssessmentRequestV1 struct {
	SchemaVersion      string `json:"schema_version"`
	MethodologyVersion string `json:"methodology_version"`
	DeviceID           string `json:"device_id"`
	// Action is the scenario compared with replacement: repair, upgrade, retain or replace.
	Action       string  `json:"action"`
	DeviceClass  string  `json:"device_class"`
	PartCategory *string `json:"part_category"`
	GridRegion   string  `json:"grid_region"`
	// HorizonMonths is the positive assessment horizon.
	HorizonMonths *float64 `json:"horizon_months"`
	// Annual electricity use of the current and of the replacement device, in kWh per year.
	CurrentEnergyKWhPerYear     *float64 `json:"current_energy_kwh_per_year"`
	ReplacementEnergyKWhPerYear *float64 `json:"replacement_energy_kwh_per_year"`
}

func (r *SustainabilityAssessmentRequestV1) UnmarshalJSON(data []byte) error {
	type alias SustainabilityAssessmentRequestV1
	var decoded alias
	nullable := []string{"part_category", "horizon_months", "current_energy_kwh_per_year", "replacement_energy_kwh_per_year"}
	if err := decodeLifecycleObject(data, &decoded, nullable, "schema_version", "methodology_version", "device_id", "action", "device_class",
		"part_category", "grid_region", "horizon_months", "current_energy_kwh_per_year", "replacement_energy_kwh_per_year"); err != nil {
		return err
	}
	*r = SustainabilityAssessmentRequestV1(decoded)
	return nil
}

var sustainabilityActions = map[string]bool{"repair": true, "upgrade": true, "retain": true, "replace": true}

// Validate refuses malformed requests. A methodology version other than v1 is
// well formed and yields methodology_incompatible.
func (r SustainabilityAssessmentRequestV1) Validate() error {
	if r.SchemaVersion != SustainabilityAssessmentRequestV1Version || !sustainabilityTokenPattern.MatchString(r.MethodologyVersion) ||
		!opaqueIDPattern.MatchString(r.DeviceID) || !sustainabilityActions[r.Action] || !sustainabilityTokenPattern.MatchString(r.DeviceClass) ||
		!sustainabilityTokenPattern.MatchString(r.GridRegion) || (r.PartCategory != nil && !sustainabilityTokenPattern.MatchString(*r.PartCategory)) {
		return SustainabilityRejectionInvalidRequest
	}
	if !lifecycleNumber(r.HorizonMonths, math.SmallestNonzeroFloat64, 1200) || !lifecycleNumber(r.CurrentEnergyKWhPerYear, 0, 1e6) ||
		!lifecycleNumber(r.ReplacementEnergyKWhPerYear, 0, 1e6) {
		return SustainabilityRejectionInvalidRequest
	}
	return nil
}

// SustainabilityScenarioV1 is the carbon and e-waste of one scenario over the horizon.
type SustainabilityScenarioV1 struct {
	CarbonKGCO2e SustainabilityIntervalV1 `json:"carbon_kg_co2e"`
	EWasteKG     SustainabilityIntervalV1 `json:"e_waste_kg"`
}

// SustainabilityAssessmentV1 is the answer. Outputs are null exactly when
// status is insufficient_evidence, and then reasons say why.
type SustainabilityAssessmentV1 struct {
	SchemaVersion       string                            `json:"schema_version"`
	MethodologyVersion  string                            `json:"methodology_version"`
	FactorSetVersion    *string                           `json:"factor_set_version"`
	FactorSetSHA256     *string                           `json:"factor_set_sha256"`
	DeviceID            string                            `json:"device_id"`
	GeneratedAt         time.Time                         `json:"generated_at"`
	Request             SustainabilityAssessmentRequestV1 `json:"request"`
	Status              string                            `json:"status"`
	Reasons             []string                          `json:"reasons"`
	FactorsUsed         []SustainabilityFactorV1          `json:"factors_used"`
	Baseline            *SustainabilityScenarioV1         `json:"baseline"`
	Scenario            *SustainabilityScenarioV1         `json:"scenario"`
	CarbonAvoidedKGCO2e *SustainabilityIntervalV1         `json:"carbon_avoided_kg_co2e"`
	EWasteAvoidedKG     *SustainabilityIntervalV1         `json:"e_waste_avoided_kg"`
	ScorePercent        *SustainabilityIntervalV1         `json:"score_percent"`
}

// Validate checks the output state rules and that the avoided quantities and
// score follow from the stated baseline and scenario.
func (a SustainabilityAssessmentV1) Validate() error {
	if a.SchemaVersion != SustainabilityAssessmentV1Version || a.MethodologyVersion != SustainabilityMethodologyV1 || a.GeneratedAt.IsZero() ||
		a.DeviceID != a.Request.DeviceID || a.Request.Validate() != nil || a.Reasons == nil || a.FactorsUsed == nil ||
		(a.FactorSetVersion == nil) != (a.FactorSetSHA256 == nil) || !nullableLifecycleDigest(a.FactorSetSHA256) {
		return fmt.Errorf("invalid sustainability assessment header")
	}
	if !sort.StringsAreSorted(a.Reasons) {
		return fmt.Errorf("reasons must be sorted")
	}
	for _, f := range a.FactorsUsed {
		if err := f.Validate(); err != nil {
			return err
		}
	}
	outputs := a.Baseline != nil && a.Scenario != nil && a.CarbonAvoidedKGCO2e != nil && a.EWasteAvoidedKG != nil && a.ScorePercent != nil
	none := a.Baseline == nil && a.Scenario == nil && a.CarbonAvoidedKGCO2e == nil && a.EWasteAvoidedKG == nil && a.ScorePercent == nil
	switch a.Status {
	case "insufficient_evidence":
		if !none || len(a.Reasons) == 0 {
			return fmt.Errorf("insufficient_evidence requires reasons and null outputs")
		}
		return nil
	case "complete":
		if !outputs || len(a.Reasons) != 0 || a.FactorSetSHA256 == nil || len(a.FactorsUsed) == 0 {
			return fmt.Errorf("complete requires every output, a factor set and no reasons")
		}
	default:
		return fmt.Errorf("status must be complete or insufficient_evidence")
	}
	b, s := *a.Baseline, *a.Scenario
	for _, i := range []SustainabilityIntervalV1{b.CarbonKGCO2e, b.EWasteKG, s.CarbonKGCO2e, s.EWasteKG, *a.CarbonAvoidedKGCO2e, *a.EWasteAvoidedKG, *a.ScorePercent} {
		if !i.ordered() {
			return fmt.Errorf("every interval must be finite and ordered")
		}
	}
	if b.CarbonKGCO2e.Low <= 0 {
		return fmt.Errorf("complete output requires positive baseline carbon")
	}
	want := SustainabilityAvoided(b, s, a.Request.Action == "replace")
	carbon, ewaste, score := want.Carbon, want.EWaste, want.Score
	for _, pair := range [][2]SustainabilityIntervalV1{{*a.CarbonAvoidedKGCO2e, carbon}, {*a.EWasteAvoidedKG, ewaste}, {*a.ScorePercent, score}} {
		if !sustainabilityClose(pair[0], pair[1]) {
			return fmt.Errorf("outputs do not follow from baseline and scenario under %s", SustainabilityMethodologyV1)
		}
	}
	return nil
}

// SustainabilityAvoidedV1 is the avoided carbon, e-waste and score.
type SustainabilityAvoidedV1 struct{ Carbon, EWaste, Score SustainabilityIntervalV1 }

// SustainabilityAvoided applies the methodology's comparison: avoided =
// baseline - scenario, bounded by interval arithmetic, and score = avoided
// carbon as a percentage of baseline carbon, clamped to [0, 100]. The bounds
// treat baseline and scenario as independent, so they are conservative (wider
// than a joint calculation) and are not a confidence interval. When the
// scenario is the baseline itself (replace), nothing is avoided, exactly.
func SustainabilityAvoided(b, s SustainabilityScenarioV1, identical bool) SustainabilityAvoidedV1 {
	if identical {
		return SustainabilityAvoidedV1{}
	}
	sub := func(x, y SustainabilityIntervalV1) SustainabilityIntervalV1 {
		return SustainabilityIntervalV1{Low: x.Low - y.High, Point: x.Point - y.Point, High: x.High - y.Low}
	}
	clamp := func(v float64) float64 { return math.Min(100, math.Max(0, v)) }
	score := SustainabilityIntervalV1{
		Low:   clamp((1 - s.CarbonKGCO2e.High/b.CarbonKGCO2e.Low) * 100),
		Point: clamp((1 - s.CarbonKGCO2e.Point/b.CarbonKGCO2e.Point) * 100),
		High:  clamp((1 - s.CarbonKGCO2e.Low/b.CarbonKGCO2e.High) * 100),
	}
	return SustainabilityAvoidedV1{Carbon: sub(b.CarbonKGCO2e, s.CarbonKGCO2e), EWaste: sub(b.EWasteKG, s.EWasteKG), Score: score}
}

func sustainabilityClose(a, e SustainabilityIntervalV1) bool {
	near := func(x, y float64) bool {
		return math.Abs(x-y) <= SustainabilityToleranceV1*math.Max(1, math.Abs(y))
	}
	return near(a.Low, e.Low) && near(a.Point, e.Point) && near(a.High, e.High)
}

// LifecycleV2 projects a complete assessment onto the lifecycle v2
// carbon-reduction.v1 point fields. An incomplete one projects to
// insufficient_evidence with null quantities. Bounds are not carried, since
// lifecycle v2 has no uncertainty fields.
func (a SustainabilityAssessmentV1) LifecycleV2() SustainabilityV2 {
	out := SustainabilityV2{MethodologyVersion: SustainabilityMethodologyV2, Status: "insufficient_evidence"}
	if a.Status != "complete" {
		return out
	}
	p := func(v float64) *float64 { return &v }
	out.Status = "complete"
	out.Inputs = SustainabilityInputsV2{AssessmentHorizonMonths: p(*a.Request.HorizonMonths),
		BaselineCarbonKGCO2e: p(a.Baseline.CarbonKGCO2e.Point), ScenarioCarbonKGCO2e: p(a.Scenario.CarbonKGCO2e.Point),
		BaselineEWasteKG: p(a.Baseline.EWasteKG.Point), ScenarioEWasteKG: p(a.Scenario.EWasteKG.Point)}
	out.CarbonAvoidedKGCO2e = p(a.Baseline.CarbonKGCO2e.Point - a.Scenario.CarbonKGCO2e.Point)
	out.EWasteAvoidedKG = p(a.Baseline.EWasteKG.Point - a.Scenario.EWasteKG.Point)
	out.ScorePercent = p(math.Max(0, *out.CarbonAvoidedKGCO2e/a.Baseline.CarbonKGCO2e.Point*100))
	return out
}
