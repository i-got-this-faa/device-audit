package lifecycle

import (
	"math"
	"testing"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

func wearSeries(first, last float64, days float64) []reliabilityWearPoint {
	return []reliabilityWearPoint{{day: 0, value: first}, {day: days, value: last}}
}

func TestProjectReliabilityWear(t *testing.T) {
	battery, storage := c.ReliabilityWearGauges()[0], c.ReliabilityWearGauges()[1]
	request := c.FleetReliabilityRequestV1{MinCohortDevices: 3}
	// Battery loses 3 points a month on a; b is already below 60; c gains.
	w := projectReliabilityWear(request, battery, map[string][]reliabilityWearPoint{
		"a": wearSeries(90, 90-3*30/c.ReliabilityDaysPerMonth, 30),
		"b": wearSeries(61, 58, 30),
		"c": wearSeries(80, 81, 30),
		"d": {{day: 0, value: 95}}, // one reading: reporting, not measured
	})
	if w.ReportingDevices != 4 || w.MeasuredDevices != 3 || w.PastThresholdDevices != 1 || w.ProjectedDevices != 1 ||
		w.BeyondHorizonDevices != 1 || w.Status != c.ReliabilityComplete || *w.SoonestMonthsToThreshold != 0 {
		t.Fatalf("battery: %+v", w)
	}
	// Sorted months are 0, (a), +Inf, so the median is device a.
	wantA := (90 - 3*30/c.ReliabilityDaysPerMonth - 60) / 3
	if math.Abs(*w.MedianMonthsToThreshold-wantA) > 1e-9 {
		t.Fatalf("median months=%v want %v", *w.MedianMonthsToThreshold, wantA)
	}

	// Two of three drives wear slower than the horizon: no median, soonest stays.
	w = projectReliabilityWear(request, storage, map[string][]reliabilityWearPoint{
		"a": wearSeries(10, 10.1, 30), "b": wearSeries(20, 20, 30), "c": wearSeries(50, 60, 30),
	})
	if w.MedianMonthsToThreshold != nil || w.SoonestMonthsToThreshold == nil || w.BeyondHorizonDevices != 2 {
		t.Fatalf("storage beyond horizon: %+v", w)
	}
	// Readings closer together than the minimum span give no rate.
	w = projectReliabilityWear(request, storage, map[string][]reliabilityWearPoint{"a": wearSeries(10, 12, c.ReliabilityWearMinSpanDays-1)})
	if w.MeasuredDevices != 0 || w.Status != c.ReliabilityInsufficientEvidence || w.MedianReading != nil {
		t.Fatalf("short span: %+v", w)
	}
}
