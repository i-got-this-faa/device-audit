package peripherals

import (
	"reflect"
	"testing"
	"time"
)

func TestCycleTrendUsesLatestResponseAndRetainsNonresponses(t *testing.T) {
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	c := Cycle{SurveyID: "december", OpensAt: now.Add(-time.Hour), AsOf: now, EligibleDeviceIDs: []string{"a", "b", "c", "d"}}
	a1 := Response{"december", "a1", "a", now.Add(-5 * time.Minute), Working, Working, Working}
	a2 := Response{"december", "a2", "a", now.Add(-3 * time.Minute), NotWorking, Intermittent, Working}
	retry := a1
	retry.ReceivedAt = now.Add(-time.Minute)
	b := Response{"december", "b1", "b", now, NotPresent, NotSure, Working}
	other := Response{"november", "c1", "c", now.Add(-time.Minute), Working, Working, Working}
	late := Response{"december", "d1", "d", now.Add(time.Minute), Working, Working, Working}
	got, err := SummarizeCycle(c, []Response{retry, b, a2, a1, other, late})
	if err != nil {
		t.Fatal(err)
	}
	pct := 50.0
	want := CycleTrend{
		SurveyID: "december", AsOf: now, EligibleDevices: 4, RespondedDevices: 2, Nonrespondents: 2, ResponseRatePercent: &pct,
		Monitor: Breakdown{NotWorking: 1, NotPresent: 1}, Keyboard: Breakdown{Intermittent: 1, NotSure: 1}, Mouse: Breakdown{Working: 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected report: %+v", got)
	}
}

func TestCycleTrendRefusesCrossDeviceAndConflictingResponse(t *testing.T) {
	now := time.Now()
	c := Cycle{SurveyID: "pilot", OpensAt: now, AsOf: now, EligibleDeviceIDs: []string{"a", "b"}}
	a := Response{"pilot", "r1", "a", now, Working, Working, Working}
	for _, bad := range []Response{
		{"pilot", "r2", "c", now, Working, Working, Working},
		{"pilot", "r1", "b", now, Working, Working, Working},
		{"pilot", "r1", "a", now, Working, Working, NotWorking},
		{"pilot", "r2", "a", now, Working, "", Working},
	} {
		if _, err := SummarizeCycle(c, []Response{a, bad}); err == nil {
			t.Fatalf("accepted invalid response: %+v", bad)
		}
	}
	c.EligibleDeviceIDs = nil
	got, err := SummarizeCycle(c, nil)
	if err != nil || got.ResponseRatePercent != nil || got.EligibleDevices != 0 {
		t.Fatalf("empty cohort: %+v, %v", got, err)
	}
}
