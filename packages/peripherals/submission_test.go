package peripherals

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSubmissionVersionsAndObservedTime(t *testing.T) {
	base := Submission{SchemaVersion: SubmissionVersion, SurveyID: strings.Repeat("a", 32), ResponseID: strings.Repeat("b", 32),
		Monitor: NotWorking, Keyboard: Working, Mouse: NotPresent}
	if base.Validate() != nil {
		t.Fatal("v1 answer refused")
	}
	timed := base
	timed.MonitorObserved = ObservedPastWeek
	if timed.Validate() == nil {
		t.Fatal("v1 accepted an observed time")
	}
	timed.SchemaVersion = SubmissionV2Version
	if timed.Validate() != nil {
		t.Fatal("v2 observed time refused")
	}
	for _, bad := range []func(*Submission){
		func(s *Submission) { s.KeyboardObserved = ObservedToday }, // working keyboard
		func(s *Submission) { s.MouseObserved = ObservedToday },    // not present
		func(s *Submission) { s.MonitorObserved = "yesterday" },
		func(s *Submission) { s.SchemaVersion = "device-audit.peripheral-survey-submission.v3" },
	} {
		s := timed
		bad(&s)
		if s.Validate() == nil {
			t.Fatalf("accepted %+v", s)
		}
	}
	v2 := base
	v2.SchemaVersion = SubmissionV2Version
	if !base.SameAnswer(v2) || base.SameAnswer(timed) {
		t.Fatal("retry comparison must ignore only the schema version")
	}
}

func TestScheduleBoundsAndWindows(t *testing.T) {
	from, until := 21, 7
	s, err := Schedule{DeviceIDs: []string{"a", "b"}, Days: 3, Cycles: 3, IntervalDays: 7, QuietFrom: &from, QuietUntil: &until}.Normalize()
	if err != nil || s.DeferHours != DefaultDeferHours {
		t.Fatalf("schedule=%+v err=%v", s, err)
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	w := s.Windows(start)
	if len(w) != 3 || !w[2][0].Equal(start.Add(14*24*time.Hour)) || !w[2][1].Equal(start.Add(17*24*time.Hour)) {
		t.Fatalf("windows=%v", w)
	}
	if one, err := (Schedule{DeviceIDs: []string{"a"}, Days: 5}).Normalize(); err != nil || one.Cycles != 1 || one.IntervalDays != 5 {
		t.Fatalf("defaults=%+v err=%v", one, err)
	}
	bad := 24
	for _, s := range []Schedule{
		{DeviceIDs: []string{"a", "a"}, Days: 1},
		{DeviceIDs: []string{"a"}, Days: 7, Cycles: 2, IntervalDays: 6}, // overlapping cycles
		{DeviceIDs: []string{"a"}, Days: 1, Cycles: 13},
		{DeviceIDs: []string{"a"}, Days: 1, QuietFrom: &from},
		{DeviceIDs: []string{"a"}, Days: 1, QuietFrom: &from, QuietUntil: &bad},
		{DeviceIDs: []string{"a"}, Days: 1, DeferHours: 73},
		{DeviceIDs: []string{"a"}, Days: 1, CooldownDays: -1},
		{DeviceIDs: nil, Days: 1},
	} {
		if _, err := s.Normalize(); !errors.Is(err, ErrInvalidSchedule) {
			t.Fatalf("accepted %+v", s)
		}
	}
}

func TestAssignmentValid(t *testing.T) {
	now := time.Now()
	h := 3
	a := Assignment{SurveyID: strings.Repeat("a", 32), OpensAt: now, ClosesAt: now.Add(time.Hour)}
	if !a.Valid() {
		t.Fatal("plain assignment refused")
	}
	a.QuietFrom = &h
	if a.Valid() {
		t.Fatal("unpaired quiet hour accepted")
	}
}
