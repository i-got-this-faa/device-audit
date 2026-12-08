package lifecycle

import (
	"math"
	"slices"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

type reliabilityLayerEvidence struct {
	observed bool
	issue    bool
	modes    []string
	causes   map[string][]string // failure mode to condition signals
}

type reliabilityEvidence struct {
	telemetryObserved bool
	layers            [5]reliabilityLayerEvidence
	wear              map[string]float64 // device-level gauge readings only
}

func (e *reliabilityEvidence) merge(day ReliabilityDayEvidence) {
	for i, layer := range c.ReliabilityLayers() {
		result, observed := day[layer]
		if !observed {
			continue
		}
		e.layers[i].observed = true
		e.layers[i].issue = e.layers[i].issue || result.Issue
		for _, mode := range result.FailureModes {
			if !slices.Contains(e.layers[i].modes, mode) {
				e.layers[i].modes = append(e.layers[i].modes, mode)
			}
		}
		for mode, causes := range result.Causes {
			if e.layers[i].causes == nil {
				e.layers[i].causes = make(map[string][]string)
			}
			merged := slices.Concat(e.layers[i].causes[mode], causes)
			slices.Sort(merged)
			e.layers[i].causes[mode] = slices.Compact(merged)
		}
	}
}

func (e reliabilityEvidence) addAny(tally *reliabilityTally, device string) {
	observed, issue := e.telemetryObserved, false
	for _, evidence := range e.layers {
		observed = observed || evidence.observed
		issue = issue || evidence.issue
	}
	if observed {
		tally.add(device, 1, intFromBool(issue))
	}
}

type reliabilityCounts struct {
	observedDevices int
	affectedDevices int
	observedDays    int
	issueDays       int
}

func (s reliabilityCounts) passes(request c.FleetReliabilityRequestV1) bool {
	return s.observedDevices >= request.MinCohortDevices && s.observedDays >= request.MinObservedDeviceDays
}

func (s reliabilityCounts) metrics() c.ReliabilityMetricsV1 {
	m := c.ReliabilityMetricsV1{ObservedDevices: s.observedDevices, ObservedDeviceDays: s.observedDays,
		AffectedDevices: s.affectedDevices, IssueDeviceDays: s.issueDays}
	if s.observedDays > 0 {
		rate := 1000 * float64(s.issueDays) / float64(s.observedDays)
		share := float64(s.affectedDevices) / float64(s.observedDevices)
		m.RatePer1000DeviceDays = &rate
		m.RateCI95 = poissonRateCI95(s.issueDays, s.observedDays)
		m.AffectedDeviceShare = &share
		m.AffectedDeviceShareCI95 = wilsonCI95(share, s.observedDevices)
	}
	return m
}

type reliabilityDeviceCounts struct {
	days   int
	issues int
}

type reliabilityTally struct {
	counts  reliabilityCounts
	devices map[string]reliabilityDeviceCounts
}

func (t *reliabilityTally) add(device string, days, issues int) {
	if t.devices == nil {
		t.devices = make(map[string]reliabilityDeviceCounts)
	}
	prior := t.devices[device]
	t.counts.observedDevices += intFromBool(prior.days == 0)
	t.counts.affectedDevices += intFromBool(prior.issues == 0 && issues > 0)
	t.counts.observedDays += days
	t.counts.issueDays += issues
	t.devices[device] = reliabilityDeviceCounts{days: prior.days + days, issues: prior.issues + issues}
}

func (t reliabilityTally) excluding(excluded map[string]bool) reliabilityCounts {
	counts := t.counts
	for device := range excluded {
		if prior, ok := t.devices[device]; ok {
			counts.observedDevices--
			counts.affectedDevices -= intFromBool(prior.issues > 0)
			counts.observedDays -= prior.days
			counts.issueDays -= prior.issues
		}
	}
	return counts
}

func (t *reliabilityTally) merge(other *reliabilityTally, excluded map[string]bool) {
	for device, counts := range other.devices {
		if _, skip := excluded[device]; !skip {
			t.add(device, counts.days, counts.issues)
		}
	}
}

type reliabilityMode struct {
	layer c.ReliabilityLayer
	mode  string
}

type reliabilityPopulation struct {
	enrolled map[string]bool // true if any eligible day is missing grouping metadata
	missing  int
	anyIssue reliabilityTally
	layers   [5]reliabilityTally
	modes    map[reliabilityMode]int
}

func (p *reliabilityPopulation) add(device string, evidence reliabilityEvidence, missing, trackModes bool) {
	if p.enrolled == nil {
		p.enrolled = make(map[string]bool)
	}
	priorMissing := p.enrolled[device]
	p.enrolled[device] = priorMissing || missing
	p.missing += intFromBool(missing && !priorMissing)
	evidence.addAny(&p.anyIssue, device)
	for i, layer := range c.ReliabilityLayers() {
		result := evidence.layers[i]
		if !result.observed {
			continue
		}
		p.layers[i].add(device, 1, intFromBool(result.issue))
		if trackModes {
			for _, mode := range result.modes {
				if p.modes == nil {
					p.modes = make(map[reliabilityMode]int)
				}
				p.modes[reliabilityMode{layer: layer, mode: mode}]++
			}
		}
	}
}

func (p reliabilityPopulation) summary(request c.FleetReliabilityRequestV1) c.ReliabilitySummaryV1 {
	status := c.ReliabilityInsufficientEvidence
	if p.anyIssue.counts.passes(request) {
		status = c.ReliabilityComplete
	}
	layers := make([]c.ReliabilityLayerMetricsV1, 0, len(c.ReliabilityLayers()))
	for i, layer := range c.ReliabilityLayers() {
		layers = append(layers, c.ReliabilityLayerMetricsV1{Layer: layer, ReliabilityMetricsV1: p.layers[i].counts.metrics()})
	}
	return c.ReliabilitySummaryV1{Status: status, EnrolledDevices: len(p.enrolled), MissingMetadataDevices: p.missing,
		AnyIssue: p.anyIssue.counts.metrics(), Layers: layers}
}

func (p reliabilityPopulation) topModes() []c.ReliabilityFailureModeV1 {
	modes := make([]c.ReliabilityFailureModeV1, 0, len(p.modes))
	for key, days := range p.modes {
		modes = append(modes, c.ReliabilityFailureModeV1{Layer: key.layer, Mode: key.mode, IssueDeviceDays: days})
	}
	slices.SortFunc(modes, c.ReliabilityFailureModeV1.Compare)
	return modes[:min(5, len(modes))]
}

func intFromBool(value bool) int {
	if value {
		return 1
	}
	return 0
}

func reliabilityComparison(request c.FleetReliabilityRequestV1, cohort, reference reliabilityCounts) *c.ReliabilityComparisonV1 {
	if !cohort.passes(request) || !reference.passes(request) {
		return nil
	}
	comparison := c.ReliabilityComparisonV1{Cohort: cohort.metrics(), Reference: reference.metrics()}
	comparison.RateRatio, comparison.Direction = c.ReliabilityRateComparison(comparison.Cohort, comparison.Reference)
	return &comparison
}

const reliabilityNormal95 = 1.959963984540054

func wilsonCI95(share float64, observed int) *c.ReliabilityIntervalV1 {
	n := float64(observed)
	z2 := reliabilityNormal95 * reliabilityNormal95
	center := share + z2/(2*n)
	margin := reliabilityNormal95 * math.Sqrt(share*(1-share)/n+z2/(4*n*n))
	scale := 1 + z2/n
	return &c.ReliabilityIntervalV1{
		Lower: min(share, max(0, (center-margin)/scale)),
		Upper: max(share, min(1, (center+margin)/scale)),
	}
}

// poissonRateCI95 uses equal-tailed Garwood limits. Small counts are inverted
// directly from the Poisson CDF. Above 32, Byar's approximation to chi-square
// quantiles avoids an iteration cost proportional to the event count.
func poissonRateCI95(issues, observedDays int) *c.ReliabilityIntervalV1 {
	var lower, upper float64
	switch {
	case issues == 0:
		upper = -math.Log(0.025)
	case issues <= 32:
		lower = poissonMeanAtCDF(issues-1, 0.975)
		upper = poissonMeanAtCDF(issues, 0.025)
	default:
		lower = byarPoissonLimit(float64(issues), -reliabilityNormal95)
		upper = byarPoissonLimit(float64(issues)+1, reliabilityNormal95)
	}
	scale := 1000 / float64(observedDays)
	return &c.ReliabilityIntervalV1{Lower: lower * scale, Upper: upper * scale}
}

func byarPoissonLimit(count, z float64) float64 {
	return count * math.Pow(1-1/(9*count)+z/(3*math.Sqrt(count)), 3)
}

func poissonMeanAtCDF(count int, percentile float64) float64 {
	lo, hi := 0.0, float64(2*(count+1)+32)
	for range 50 {
		mean := (lo + hi) / 2
		probability := math.Exp(-mean)
		cdf := probability
		for i := 1; i <= count; i++ {
			probability *= mean / float64(i)
			cdf += probability
		}
		if cdf > percentile {
			lo = mean
		} else {
			hi = mean
		}
	}
	return (lo + hi) / 2
}
