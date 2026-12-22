package contracts

import (
	"strings"
	"testing"
	"time"
)

func TestPerformanceFeedbackDueAt(t *testing.T) {
	// The endpoint's own zone decides, not UTC.
	zone := time.FixedZone("IST", 5*3600+1800)
	closes := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		clock string
		times []string
		now   bool
		want  bool
	}{
		{"07:59", nil, false, false},
		{"08:00", nil, false, true},
		{"19:59", nil, false, true},
		{"20:00", nil, false, false},
		{"23:30", nil, true, true},
		{"09:59", []string{"10:00", "15:30"}, false, false},
		{"10:00", []string{"10:00", "15:30"}, false, true},
		{"10:59", []string{"10:00", "15:30"}, false, true},
		{"11:00", []string{"10:00", "15:30"}, false, false},
		{"16:10", []string{"10:00", "15:30"}, false, true},
		// A chosen time wins over working hours and runs past midnight.
		{"23:45", []string{"23:40"}, false, true},
		{"00:20", []string{"23:40"}, false, true},
		{"00:40", []string{"23:40"}, false, false},
	} {
		at, err := time.ParseInLocation("2006-01-02 15:04", "2026-12-22 "+tc.clock, zone)
		if err != nil {
			t.Fatal(err)
		}
		ask := PerformanceFeedbackAskV1{ClosesAt: closes, Times: tc.times, Now: tc.now}
		if got := ask.DueAt(at); got != tc.want {
			t.Errorf("%s times=%v now=%t: due=%t want %t", tc.clock, tc.times, tc.now, got, tc.want)
		}
		if ask.DueAt(closes) {
			t.Errorf("%s: due after it closed", tc.clock)
		}
	}
}

func TestPerformanceFeedbackAnswerValidate(t *testing.T) {
	good := PerformanceFeedbackAnswerV1{SchemaVersion: PerformanceFeedbackAnswerV1Version, ScheduleID: strings.Repeat("a", 32), AnswerID: strings.Repeat("b", 32), Rating: 5, Issue: "freezes"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*PerformanceFeedbackAnswerV1){
		"version":  func(a *PerformanceFeedbackAnswerV1) { a.SchemaVersion = "v1" },
		"schedule": func(a *PerformanceFeedbackAnswerV1) { a.ScheduleID = "x" },
		"round":    func(a *PerformanceFeedbackAnswerV1) { a.Round = -1 },
		"answer":   func(a *PerformanceFeedbackAnswerV1) { a.AnswerID = "" },
		"low":      func(a *PerformanceFeedbackAnswerV1) { a.Rating = 0 },
		"high":     func(a *PerformanceFeedbackAnswerV1) { a.Rating = 6 },
		"issue":    func(a *PerformanceFeedbackAnswerV1) { a.Issue = "my boss is slow" },
	} {
		bad := good
		change(&bad)
		if bad.Validate() == nil {
			t.Errorf("%s accepted: %+v", name, bad)
		}
	}
	if ValidFeedbackTimes([]string{"9:00"}) || ValidFeedbackTimes([]string{"24:00"}) || ValidFeedbackTimes([]string{"09:00", "09:00"}) {
		t.Error("accepted an invalid time list")
	}
}
