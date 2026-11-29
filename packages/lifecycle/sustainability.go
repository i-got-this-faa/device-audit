package lifecycle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// FactorSet is a validated operator factor set and the SHA-256 of the exact
// bytes it was loaded from, so an assessment names the factors it used.
type FactorSet struct {
	Set    contracts.SustainabilityFactorSetV1
	SHA256 string
	byKey  map[string]contracts.SustainabilityFactorV1
}

// LoadFactorSet decodes one strict factor set document. Malformed sets,
// unknown units, unordered ranges, duplicate factors and missing sources are
// refused, so a bad file stops the controller rather than skewing results.
func LoadFactorSet(data []byte) (*FactorSet, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var set contracts.SustainabilityFactorSetV1
	if err := decoder.Decode(&set); err != nil {
		return nil, fmt.Errorf("%w: %v", contracts.SustainabilityRejectionInvalidFactorSet, err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", contracts.SustainabilityRejectionInvalidFactorSet)
	}
	if err := set.Validate(); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	out := &FactorSet{Set: set, SHA256: hex.EncodeToString(digest[:]), byKey: map[string]contracts.SustainabilityFactorV1{}}
	for _, f := range set.Factors {
		out.byKey[f.Key()] = f
	}
	return out, nil
}

// AssessSustainability applies device-sustainability.v1 to one scenario. It
// is a pure function of the factor set, the request and now. A missing
// factor set, factor or input, or an incompatible methodology, yields
// insufficient_evidence with null outputs; a malformed request is refused.
//
// Over a horizon of H years (horizon_months / 12) and grid intensity G:
//
//	baseline (replace now): carbon = device embodied + H * replacement energy * G
//	                        e-waste = device mass (the retired device)
//	retain:                 carbon = H * current energy * G, e-waste = 0
//	repair, upgrade:        carbon = part embodied + H * current energy * G
//	                        e-waste = part mass (the removed part)
//	replace:                the baseline itself, so nothing is avoided
//
// Every term is nonnegative and increasing in its factor, so the lower bound
// uses every factor's low value and the upper bound every high value. Energy
// inputs are point values. Avoided quantities and the score follow
// contracts.SustainabilityAvoided.
func AssessSustainability(factors *FactorSet, request contracts.SustainabilityAssessmentRequestV1, now time.Time) (contracts.SustainabilityAssessmentV1, error) {
	if err := request.Validate(); err != nil {
		return contracts.SustainabilityAssessmentV1{}, err
	}
	if now.IsZero() {
		return contracts.SustainabilityAssessmentV1{}, errors.New("lifecycle: evaluation time is required")
	}
	out := contracts.SustainabilityAssessmentV1{SchemaVersion: contracts.SustainabilityAssessmentV1Version,
		MethodologyVersion: contracts.SustainabilityMethodologyV1, DeviceID: request.DeviceID, GeneratedAt: now.UTC(),
		Request: request, Reasons: []string{}, FactorsUsed: []contracts.SustainabilityFactorV1{}}
	finish := func() (contracts.SustainabilityAssessmentV1, error) {
		sort.Strings(out.Reasons)
		out.Status = "complete"
		if len(out.Reasons) > 0 {
			out.Status = "insufficient_evidence"
			out.Baseline, out.Scenario, out.CarbonAvoidedKGCO2e, out.EWasteAvoidedKG, out.ScorePercent = nil, nil, nil, nil, nil
		}
		sort.Slice(out.FactorsUsed, func(i, j int) bool { return out.FactorsUsed[i].Key() < out.FactorsUsed[j].Key() })
		if err := out.Validate(); err != nil {
			return contracts.SustainabilityAssessmentV1{}, err
		}
		return out, nil
	}
	if factors == nil {
		out.Reasons = append(out.Reasons, contracts.SustainabilityReasonFactorSetMissing)
		return finish()
	}
	version, digest := factors.Set.FactorSetVersion, factors.SHA256
	out.FactorSetVersion, out.FactorSetSHA256 = &version, &digest
	if request.MethodologyVersion != contracts.SustainabilityMethodologyV1 || factors.Set.MethodologyVersion != contracts.SustainabilityMethodologyV1 {
		out.Reasons = append(out.Reasons, contracts.SustainabilityReasonMethodologyMismatch)
		return finish()
	}

	factor := func(kind, subject string) contracts.SustainabilityIntervalV1 {
		f, ok := factors.byKey[kind+"/"+subject]
		if !ok {
			out.Reasons = append(out.Reasons, contracts.SustainabilityReasonFactorMissing+":"+kind+"/"+subject)
			return contracts.SustainabilityIntervalV1{}
		}
		out.FactorsUsed = append(out.FactorsUsed, f)
		return f.Value
	}
	device, grid := "device:"+request.DeviceClass, "grid:"+request.GridRegion
	deviceCarbon := factor(contracts.FactorDeviceEmbodiedCarbon, device)
	deviceMass := factor(contracts.FactorDeviceMass, device)
	intensity := factor(contracts.FactorGridIntensity, grid)
	var partCarbon, partMass contracts.SustainabilityIntervalV1
	if request.Action == "repair" || request.Action == "upgrade" {
		if request.PartCategory == nil {
			out.Reasons = append(out.Reasons, contracts.SustainabilityReasonPartCategoryMissing)
		} else {
			part := "part:" + *request.PartCategory
			partCarbon = factor(contracts.FactorPartEmbodiedCarbon, part)
			partMass = factor(contracts.FactorPartMass, part)
		}
	}
	if request.HorizonMonths == nil {
		out.Reasons = append(out.Reasons, contracts.SustainabilityReasonHorizonMissing)
	}
	if request.ReplacementEnergyKWhPerYear == nil || (request.Action != "replace" && request.CurrentEnergyKWhPerYear == nil) {
		out.Reasons = append(out.Reasons, contracts.SustainabilityReasonEnergyMissing)
	}
	if len(out.Reasons) > 0 {
		return finish()
	}

	years := *request.HorizonMonths / 12
	use := func(kwhPerYear float64) contracts.SustainabilityIntervalV1 {
		e := years * kwhPerYear
		return contracts.SustainabilityIntervalV1{Low: e * intensity.Low, Point: e * intensity.Point, High: e * intensity.High}
	}
	add := func(a, b contracts.SustainabilityIntervalV1) contracts.SustainabilityIntervalV1 {
		return contracts.SustainabilityIntervalV1{Low: a.Low + b.Low, Point: a.Point + b.Point, High: a.High + b.High}
	}
	baseline := contracts.SustainabilityScenarioV1{CarbonKGCO2e: add(deviceCarbon, use(*request.ReplacementEnergyKWhPerYear)), EWasteKG: deviceMass}
	scenario := baseline
	switch request.Action {
	case "retain":
		scenario = contracts.SustainabilityScenarioV1{CarbonKGCO2e: use(*request.CurrentEnergyKWhPerYear)}
	case "repair", "upgrade":
		scenario = contracts.SustainabilityScenarioV1{CarbonKGCO2e: add(partCarbon, use(*request.CurrentEnergyKWhPerYear)), EWasteKG: partMass}
	}
	if baseline.CarbonKGCO2e.Low <= 0 {
		out.Reasons = append(out.Reasons, contracts.SustainabilityReasonBaselineCarbonAbsent)
		return finish()
	}
	avoided := contracts.SustainabilityAvoided(baseline, scenario, request.Action == "replace")
	out.Baseline, out.Scenario = &baseline, &scenario
	out.CarbonAvoidedKGCO2e, out.EWasteAvoidedKG, out.ScorePercent = &avoided.Carbon, &avoided.EWaste, &avoided.Score
	return finish()
}
