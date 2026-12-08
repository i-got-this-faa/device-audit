package lifecycle

import (
	"fmt"
	"regexp"
	"slices"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

var reliabilityID = regexp.MustCompile(c.OpaqueIDPattern)

// ReliabilityDay is one enrolled device on one UTC day. Inventory is the
// snapshot effective for that day. A nil snapshot represents missing inventory.
// Only corroborated, already classified findings belong in the evidence maps.
type ReliabilityDay struct {
	DeploymentID      string
	DeviceID          string
	Day               time.Time
	Inventory         *c.InventoryV2
	TelemetryObserved bool // a validated device sample, independent of layer evaluation
	DeviceEvidence    ReliabilityDayEvidence
	ComponentEvidence map[string]ReliabilityDayEvidence // keyed by inventory component ID
	// Wear holds the day's last wear gauge readings, keyed by gauge name.
	Wear map[string]float64
}

// ReliabilityDayEvidence has one entry per evaluated layer. An absent entry
// supplies no coverage. A present entry with Issue false records an evaluation
// with no qualifying issue for that layer and day.
type ReliabilityDayEvidence map[c.ReliabilityLayer]ReliabilityLayerDay

// ReliabilityLayerDay is one layer's result. Causes maps a failure mode to
// the condition signals that raised it; layers without signals leave it empty.
type ReliabilityLayerDay struct {
	Issue        bool
	FailureModes []string
	Causes       map[string][]string `json:",omitempty"`
}

type reliabilityStratum struct {
	class string
	year  int
}

type reliabilityDayKey struct {
	device string
	day    int64
}

type reliabilityCohort struct {
	total     reliabilityPopulation
	breakdown reliabilityBreakdown
	months    map[time.Time]*reliabilityPopulation
	strata    map[reliabilityStratum]*reliabilityTally
}

// AggregateFleetReliability computes a report for the trusted deployment scope.
// The input includes unobserved enrollment days and at most one row per device
// and UTC day. Component cohorts use component-attributed evidence and count
// each device-day at most once per cohort, even when several components match.
func AggregateFleetReliability(deploymentID string, request c.FleetReliabilityRequestV1, days []ReliabilityDay) (c.FleetReliabilityV1, error) {
	if err := request.Validate(); err != nil {
		return c.FleetReliabilityV1{}, err
	}
	if !reliabilityID.MatchString(deploymentID) || len(days) > c.MaxReliabilityCount {
		return c.FleetReliabilityV1{}, fmt.Errorf("invalid reliability deployment scope or input size")
	}

	var fleet reliabilityPopulation
	var fleetBreakdown reliabilityBreakdown
	var historical reliabilityTally
	cohorts := make(map[c.ReliabilityCohortKeyV1]*reliabilityCohort)
	peerFleet := make(map[reliabilityStratum]*reliabilityTally)
	seen := make(map[reliabilityDayKey]struct{}, len(days))
	for i, day := range days {
		if err := day.validate(deploymentID); err != nil {
			return c.FleetReliabilityV1{}, fmt.Errorf("reliability day %d: %w", i, err)
		}
		key := reliabilityDayKey{device: day.DeviceID, day: day.Day.Unix()}
		if _, duplicate := seen[key]; duplicate {
			return c.FleetReliabilityV1{}, fmt.Errorf("reliability day %d: duplicate device-day", i)
		}
		seen[key] = struct{}{}

		current := request.Contains(day.Day)
		if !current && (request.BaselineWindow == nil || !request.BaselineWindow.Contains(day.Day)) {
			continue
		}
		scope, ok := attributeReliabilityDay(request, day)
		if !ok {
			continue
		}
		if !current {
			scope.evidence.addAny(&historical, day.DeviceID)
			continue
		}
		fleet.add(day.DeviceID, scope.evidence, scope.missing, false)
		fleetBreakdown.add(day.DeviceID, day.Day, scope.evidence)
		if scope.stratum.year != 0 && scope.stratum.class != "" {
			scope.evidence.addAny(reliabilityMapEntry(peerFleet, scope.stratum), day.DeviceID)
		}
		month := reliabilityMonthStart(day.Day)
		for key, evidence := range scope.cohorts {
			cohort := reliabilityMapEntry(cohorts, key)
			if cohort.months == nil {
				cohort.months = make(map[time.Time]*reliabilityPopulation)
				cohort.strata = make(map[reliabilityStratum]*reliabilityTally)
			}
			cohort.total.add(day.DeviceID, evidence, false, true)
			cohort.breakdown.add(day.DeviceID, day.Day, evidence)
			reliabilityMapEntry(cohort.months, month).add(day.DeviceID, evidence, false, false)
			if scope.stratum.year != 0 && scope.stratum.class != "" {
				evidence.addAny(reliabilityMapEntry(cohort.strata, scope.stratum), day.DeviceID)
			}
		}
	}

	report := c.FleetReliabilityV1{
		SchemaVersion:  c.FleetReliabilityV1Version,
		Request:        request,
		Fleet:          fleet.summary(request),
		FleetBreakdown: fleetBreakdown.result(request),
		Cohorts:        make([]c.ReliabilityCohortV1, 0, len(cohorts)),
	}
	for key, cohort := range cohorts {
		result := c.ReliabilityCohortV1{
			Key: key, Summary: cohort.total.summary(request), TopFailureModes: cohort.total.topModes(),
			Breakdown: cohort.breakdown.result(request), Trends: cohort.trends(request),
		}
		if result.Summary.Status == c.ReliabilityComplete {
			reference := historical.counts
			if request.BaselineWindow == nil {
				reference = fleet.anyIssue.excluding(cohort.total.enrolled)
			}
			result.FleetBaseline = reliabilityComparison(request, cohort.total.anyIssue.counts, reference)
			result.Peers = cohort.peers(request, peerFleet)
		}
		report.Cohorts = append(report.Cohorts, result)
	}
	slices.SortFunc(report.Cohorts, func(a, b c.ReliabilityCohortV1) int { return a.Key.Compare(b.Key) })
	rankReliabilityCohorts(report.Cohorts)
	if err := report.Validate(); err != nil {
		return c.FleetReliabilityV1{}, fmt.Errorf("fleet reliability report: %w", err)
	}
	return report, nil
}

func reliabilityMapEntry[K comparable, V any](m map[K]*V, key K) *V {
	entry := m[key]
	if entry == nil {
		entry = new(V)
		m[key] = entry
	}
	return entry
}

func (d ReliabilityDay) validate(deploymentID string) error {
	if d.DeploymentID != deploymentID || !reliabilityID.MatchString(d.DeviceID) || !c.IsReliabilityDay(d.Day) {
		return fmt.Errorf("invalid deployment, device or UTC day")
	}
	if err := d.DeviceEvidence.validate(); err != nil {
		return err
	}
	for gauge, value := range d.Wear {
		if !c.ValidReliabilityWearReading(gauge, value) {
			return fmt.Errorf("invalid wear reading")
		}
	}
	components := make(map[string]bool)
	if d.Inventory != nil {
		if err := d.Inventory.Validate(); err != nil {
			return err
		}
		for _, component := range d.Inventory.Components {
			if components[component.ID] {
				return fmt.Errorf("duplicate inventory component")
			}
			components[component.ID] = true
		}
	}
	for id, evidence := range d.ComponentEvidence {
		if !components[id] {
			return fmt.Errorf("component evidence requires an effective inventory component")
		}
		if err := evidence.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (e ReliabilityDayEvidence) validate() error {
	layers := c.ReliabilityLayers()
	for layer, result := range e {
		if !slices.Contains(layers[:], layer) || !result.Issue && len(result.FailureModes) != 0 || len(result.FailureModes) > 7 {
			return fmt.Errorf("invalid evidence layer or failure modes")
		}
		seen := make(map[string]bool, len(result.FailureModes))
		for _, mode := range result.FailureModes {
			if !c.ValidReliabilityFailureMode(mode) || seen[mode] {
				return fmt.Errorf("invalid or duplicate failure mode")
			}
			seen[mode] = true
		}
		for mode, causes := range result.Causes {
			if !seen[mode] || len(causes) == 0 || !slices.IsSorted(causes) || len(slices.Compact(slices.Clone(causes))) != len(causes) ||
				slices.ContainsFunc(causes, func(cause string) bool { return !c.ValidReliabilityCause(cause) }) {
				return fmt.Errorf("invalid failure mode causes")
			}
		}
	}
	return nil
}

type reliabilityDayScope struct {
	evidence reliabilityEvidence
	cohorts  map[c.ReliabilityCohortKeyV1]reliabilityEvidence
	stratum  reliabilityStratum
	missing  bool
}

func attributeReliabilityDay(request c.FleetReliabilityRequestV1, day ReliabilityDay) (reliabilityDayScope, bool) {
	inventory := c.InventoryV2{}
	if day.Inventory != nil {
		inventory = *day.Inventory
	}
	f := request.Filters
	if !matchesReliabilityDevice(f, inventory) {
		return reliabilityDayScope{}, false
	}
	result := reliabilityDayScope{
		stratum: reliabilityStratum{year: inventory.ManufactureYear},
		cohorts: make(map[c.ReliabilityCohortKeyV1]reliabilityEvidence),
	}
	if inventory.HardwareClass != "unknown" {
		result.stratum.class = inventory.HardwareClass
	}
	componentFilter := f.ComponentType != "" || f.ComponentManufacturer != "" || f.ComponentModel != ""
	if request.GroupBy == c.ReliabilityByComponentMakerModel {
		matched := false
		for _, component := range inventory.Components {
			model, _ := c.NormalizeHardwareLabel(component.Model)
			if !matchesReliabilityComponent(f, component, model) {
				continue
			}
			matched = true
			evidence := day.ComponentEvidence[component.ID]
			result.evidence.merge(evidence)
			if component.Manufacturer == "" || model == "" {
				result.missing = true
				continue
			}
			key := c.ReliabilityCohortKeyV1{Manufacturer: component.Manufacturer, Model: model}
			combined := result.cohorts[key]
			combined.merge(evidence)
			result.cohorts[key] = combined
		}
		result.missing = result.missing || !matched
		return result, matched || !componentFilter
	}

	if componentFilter && !slices.ContainsFunc(inventory.Components, func(component c.ComponentV2) bool {
		model, _ := c.NormalizeHardwareLabel(component.Model)
		return matchesReliabilityComponent(f, component, model)
	}) {
		return reliabilityDayScope{}, false
	}
	result.evidence.telemetryObserved = day.TelemetryObserved
	result.evidence.merge(day.DeviceEvidence)
	result.evidence.wear = day.Wear
	key := c.ReliabilityCohortKeyV1{Manufacturer: inventory.Manufacturer}
	if request.GroupBy != c.ReliabilityByManufacturer {
		key.Model = inventory.Model
	}
	if request.GroupBy == c.ReliabilityByManufacturerModelYear {
		key.ManufactureYear = inventory.ManufactureYear
	}
	result.missing = key.Manufacturer == "" ||
		request.GroupBy != c.ReliabilityByManufacturer && key.Model == "" ||
		request.GroupBy == c.ReliabilityByManufacturerModelYear && key.ManufactureYear == 0
	if !result.missing {
		result.cohorts[key] = result.evidence
	}
	return result, true
}

func matchesReliabilityDevice(f c.ReliabilityFiltersV1, i c.InventoryV2) bool {
	return (f.Manufacturer == "" || f.Manufacturer == i.Manufacturer) &&
		(f.Model == "" || f.Model == i.Model) &&
		(f.HardwareClass == "" || f.HardwareClass == i.HardwareClass) &&
		(f.GroupID == "" || f.GroupID == i.GroupID) &&
		(f.NetworkSegmentID == "" || f.NetworkSegmentID == i.NetworkSegmentID) &&
		(f.ManufactureYear == 0 || f.ManufactureYear == i.ManufactureYear) &&
		(f.MinManufactureYear == 0 || i.ManufactureYear >= f.MinManufactureYear) &&
		(f.MaxManufactureYear == 0 || i.ManufactureYear != 0 && i.ManufactureYear <= f.MaxManufactureYear)
}

func matchesReliabilityComponent(f c.ReliabilityFiltersV1, component c.ComponentV2, model string) bool {
	if f.ComponentType != "" {
		componentType, err := c.NormalizeHardwareLabel(component.Type)
		if err != nil || componentType != f.ComponentType {
			return false
		}
	}
	return (f.ComponentManufacturer == "" || f.ComponentManufacturer == component.Manufacturer) &&
		(f.ComponentModel == "" || f.ComponentModel == model)
}

func reliabilityMonthStart(day time.Time) time.Time {
	u := day.UTC()
	return time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
}

func (p reliabilityCohort) trends(request c.FleetReliabilityRequestV1) []c.ReliabilityTrendV1 {
	trends := make([]c.ReliabilityTrendV1, 0, len(p.months))
	for start := request.Start; start.Before(request.End); {
		end := c.ReliabilityMonthEnd(start, request.End)
		var population reliabilityPopulation
		if monthly := p.months[reliabilityMonthStart(start)]; monthly != nil {
			population = *monthly
		}
		trends = append(trends, c.ReliabilityTrendV1{
			ReliabilityWindowV1: c.ReliabilityWindowV1{Start: start, End: end},
			Summary:             population.summary(request),
		})
		start = end
	}
	return trends
}

func (p reliabilityCohort) peers(request c.FleetReliabilityRequestV1, fleet map[reliabilityStratum]*reliabilityTally) *c.ReliabilityComparisonV1 {
	var cohort, reference reliabilityTally
	for key, stratum := range p.strata {
		if stratum.counts.observedDays == 0 {
			continue
		}
		ref := fleet[key]
		if ref == nil || ref.excluding(p.total.enrolled).observedDays == 0 {
			continue
		}
		cohort.merge(stratum, nil)
		reference.merge(ref, p.total.enrolled)
	}
	return reliabilityComparison(request, cohort.counts, reference.counts)
}

func rankReliabilityCohorts(cohorts []c.ReliabilityCohortV1) {
	ranked := make([]*c.ReliabilityCohortV1, 0, len(cohorts))
	for i := range cohorts {
		if cohorts[i].Summary.Status == c.ReliabilityComplete {
			ranked = append(ranked, &cohorts[i])
		}
	}
	for _, highest := range []bool{false, true} {
		slices.SortFunc(ranked, func(a, b *c.ReliabilityCohortV1) int { return a.CompareRank(*b, highest) })
		for i, cohort := range ranked {
			rank := i + 1
			if highest {
				cohort.HighestIssueRank = &rank
			} else {
				cohort.LowestIssueRank = &rank
			}
		}
	}
}
