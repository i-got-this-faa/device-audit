package lifecycle

import (
	"cmp"
	"math"
	"slices"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

// reliabilityBreakdown tallies issue days by hardware category and cause,
// and collects wear gauge readings per device for the current window.
type reliabilityBreakdown struct {
	categories map[string]*reliabilityCategory
	wear       [2]map[string][]reliabilityWearPoint // gauge index, device
}

type reliabilityCategory struct {
	days    int
	devices map[string]bool
	causes  map[string]int
}

type reliabilityWearPoint struct {
	day   float64 // days since the Unix epoch
	value float64
}

func (b *reliabilityBreakdown) add(device string, day time.Time, e reliabilityEvidence) {
	// A device-day counts once per category, however many layers reported it.
	today := make(map[string]map[string]bool)
	for i, layer := range c.ReliabilityLayers() {
		result := e.layers[i]
		if !result.issue {
			continue
		}
		for _, mode := range result.modes {
			causes := result.causes[mode]
			if cause := c.ReliabilityLayerCause(layer); cause != "" {
				causes = []string{cause}
			}
			if today[mode] == nil {
				today[mode] = make(map[string]bool)
			}
			for _, cause := range causes {
				today[mode][cause] = true
			}
		}
	}
	for mode, causes := range today {
		if b.categories == nil {
			b.categories = make(map[string]*reliabilityCategory)
		}
		category := reliabilityMapEntry(b.categories, mode)
		if category.devices == nil {
			category.devices = make(map[string]bool)
			category.causes = make(map[string]int)
		}
		category.days++
		category.devices[device] = true
		for cause := range causes {
			category.causes[cause]++
		}
	}
	for i, gauge := range c.ReliabilityWearGauges() {
		if value, ok := e.wear[gauge.Name]; ok {
			if b.wear[i] == nil {
				b.wear[i] = make(map[string][]reliabilityWearPoint)
			}
			b.wear[i][device] = append(b.wear[i][device], reliabilityWearPoint{day: float64(day.Unix()) / 86400, value: value})
		}
	}
}

func (b reliabilityBreakdown) result(request c.FleetReliabilityRequestV1) c.ReliabilityBreakdownV1 {
	out := c.ReliabilityBreakdownV1{Hardware: make([]c.ReliabilityHardwareV1, 0, len(b.categories)), Wear: []c.ReliabilityWearV1{}}
	for mode, category := range b.categories {
		hardware := c.ReliabilityHardwareV1{Category: mode, IssueDeviceDays: category.days, AffectedDevices: len(category.devices),
			Causes: make([]c.ReliabilityCauseV1, 0, len(category.causes))}
		for cause, days := range category.causes {
			hardware.Causes = append(hardware.Causes, c.ReliabilityCauseV1{Cause: cause, IssueDeviceDays: days})
		}
		slices.SortFunc(hardware.Causes, c.ReliabilityCauseV1.Compare)
		out.Hardware = append(out.Hardware, hardware)
	}
	slices.SortFunc(out.Hardware, c.ReliabilityHardwareV1.Compare)
	for i, gauge := range c.ReliabilityWearGauges() {
		if len(b.wear[i]) != 0 {
			out.Wear = append(out.Wear, projectReliabilityWear(request, gauge, b.wear[i]))
		}
	}
	return out
}

// projectReliabilityWear fits each device's readings with least squares and
// projects months until the gauge crosses its replacement threshold at that
// rate. It needs two readings ReliabilityWearMinSpanDays apart per device.
func projectReliabilityWear(request c.FleetReliabilityRequestV1, gauge c.ReliabilityWearGauge, devices map[string][]reliabilityWearPoint) c.ReliabilityWearV1 {
	out := c.ReliabilityWearV1{Gauge: gauge.Name, Unit: "percent", ReplacementThreshold: gauge.Threshold,
		HorizonMonths: c.ReliabilityWearHorizonMonths, ReportingDevices: len(devices), Status: c.ReliabilityInsufficientEvidence}
	var readings, rates, months []float64
	for _, points := range devices {
		slices.SortFunc(points, func(a, b reliabilityWearPoint) int { return cmp.Compare(a.day, b.day) })
		first, last := points[0], points[len(points)-1]
		if len(points) < 2 || last.day-first.day < c.ReliabilityWearMinSpanDays {
			continue
		}
		out.MeasuredDevices++
		// Positive wear moves toward the threshold: falling battery health or
		// rising endurance used.
		wear, headroom := leastSquaresSlope(points), gauge.Threshold-last.value
		if gauge.Falling {
			wear, headroom = -wear, -headroom
		}
		perMonth := wear * c.ReliabilityDaysPerMonth
		readings, rates = append(readings, last.value), append(rates, perMonth)
		switch remaining := headroom / perMonth; {
		case headroom <= 0:
			out.PastThresholdDevices++
			months = append(months, 0)
		case perMonth <= 0 || remaining > c.ReliabilityWearHorizonMonths:
			out.BeyondHorizonDevices++
			months = append(months, math.Inf(1))
		default:
			out.ProjectedDevices++
			months = append(months, remaining)
		}
	}
	if out.MeasuredDevices == 0 || out.MeasuredDevices < request.MinCohortDevices {
		return out
	}
	out.Status = c.ReliabilityComplete
	out.MedianReading, out.MedianWearPerMonth = median(readings), median(rates)
	if !c.ReliabilityMedianBeyondHorizon(out.BeyondHorizonDevices, out.MeasuredDevices) {
		out.MedianMonthsToThreshold = median(months)
	}
	if out.PastThresholdDevices+out.ProjectedDevices != 0 {
		soonest := slices.Min(months)
		out.SoonestMonthsToThreshold = &soonest
	}
	return out
}

func leastSquaresSlope(points []reliabilityWearPoint) float64 {
	var meanX, meanY float64
	for _, p := range points {
		meanX += p.day
		meanY += p.value
	}
	n := float64(len(points))
	meanX, meanY = meanX/n, meanY/n
	var covariance, variance float64
	for _, p := range points {
		covariance += (p.day - meanX) * (p.value - meanY)
		variance += (p.day - meanX) * (p.day - meanX)
	}
	return covariance / variance
}

// median averages the two middle values of an even count. Callers rule out
// an infinite median before asking for one.
func median(values []float64) *float64 {
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	middle := len(sorted) / 2
	result := sorted[middle]
	if len(sorted)%2 == 0 {
		result = (sorted[middle-1] + sorted[middle]) / 2
	}
	return &result
}
