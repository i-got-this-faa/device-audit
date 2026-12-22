package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestPerformanceFeedbackRoundsAndReport(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	for i, id := range []string{"device:fb-a", "device:fb-b", "device:fb-c"} {
		enrollTestDevice(t, b, id)
		maker := "hp"
		if i == 2 {
			maker = "lenovo"
		}
		writeReliabilityInventory(t, b.repo, id, b.clock.Now(), 0, maker)
	}
	daily := 1
	schedule, err := b.repo.CreateFeedbackSchedule(ctx, auth.FeedbackSchedule{EveryDays: &daily, Times: []string{"15:00", "10:00"}, AllDevices: true}, "iss", "admin")
	if err != nil {
		t.Fatal(err)
	}
	asks := func(device string) []contracts.PerformanceFeedbackAskV1 {
		t.Helper()
		out, err := b.repo.FeedbackAsks(ctx, device)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	n := 0
	answer := func(device string, ask contracts.PerformanceFeedbackAskV1, rating int, issue string) error {
		t.Helper()
		n++
		in := contracts.PerformanceFeedbackAnswerV1{SchemaVersion: contracts.PerformanceFeedbackAnswerV1Version, ScheduleID: ask.ScheduleID, Round: ask.Round,
			AnswerID: fmt.Sprintf("%032x", n), Rating: rating, Issue: issue}
		created, err := b.repo.AcceptFeedback(ctx, device, in)
		if err == nil {
			if !created {
				t.Fatal("first answer was not stored")
			}
			if again, err := b.repo.AcceptFeedback(ctx, device, in); err != nil || again {
				t.Fatalf("identical retry: %t %v", again, err)
			}
			in.Rating = 6 - rating + rating%2
			if _, err := b.repo.AcceptFeedback(ctx, device, in); !errors.Is(err, errSurveyConflict) {
				t.Fatalf("changed answer: %v", err)
			}
		}
		return err
	}

	first := asks("device:fb-a")
	if len(first) != 1 || first[0].ScheduleID != schedule || first[0].Round != 0 || first[0].Now || !slices.Equal(first[0].Times, []string{"10:00", "15:00"}) ||
		!first[0].ClosesAt.Equal(b.clock.Now().Add(24*time.Hour)) {
		t.Fatalf("asks=%+v", first)
	}
	if err := answer("device:fb-a", first[0], 2, "slow_apps"); err != nil {
		t.Fatal(err)
	}
	if got := asks("device:fb-a"); len(got) != 0 {
		t.Fatalf("asked again in the same round: %+v", got)
	}

	// Asked now: it goes to the chosen device only, ahead of the schedule, and
	// in spite of the recent answer.
	closes := b.clock.Now().Add(2 * time.Hour)
	once, err := b.repo.CreateFeedbackSchedule(ctx, auth.FeedbackSchedule{Devices: []string{"device:fb-a"}, ClosesAt: &closes}, "iss", "admin")
	if err != nil {
		t.Fatal(err)
	}
	now := asks("device:fb-a")
	if len(now) != 1 || now[0].ScheduleID != once || !now[0].Now || !now[0].ClosesAt.Equal(closes) {
		t.Fatalf("asks=%+v", now)
	}
	if err := answer("device:fb-b", now[0], 1, ""); !errors.Is(err, errSurveyUnavailable) {
		t.Fatalf("answer from a device that was not asked: %v", err)
	}
	b.clock.Advance(3 * time.Hour)
	if err := answer("device:fb-a", now[0], 4, ""); !errors.Is(err, errSurveyUnavailable) {
		t.Fatalf("answer after it closed: %v", err)
	}

	// Next day: a new round, and yesterday's round no longer takes answers.
	b.clock.Advance(22 * time.Hour)
	second := asks("device:fb-a")
	if len(second) != 1 || second[0].Round != 1 {
		t.Fatalf("asks=%+v", second)
	}
	if err := answer("device:fb-b", first[0], 3, ""); !errors.Is(err, errSurveyUnavailable) {
		t.Fatalf("answer to an old round: %v", err)
	}
	if err := answer("device:fb-a", second[0], 4, ""); err != nil {
		t.Fatal(err)
	}
	if err := answer("device:fb-c", second[0], 5, ""); err != nil {
		t.Fatal(err)
	}
	report, err := b.repo.PerformanceFeedback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Schedules) != 1 || report.Schedules[0].Eligible != 3 || report.Schedules[0].Answered != 2 {
		t.Fatalf("schedules=%+v", report.Schedules)
	}
	if report.Current.Answers != 3 || *report.Current.Average != 11.0/3 || report.Current.Ratings != [5]int{0, 1, 0, 1, 1} || report.Previous.Average != nil || report.Issues["slow_apps"] != 1 {
		t.Fatalf("report=%+v", report)
	}
	if len(report.Models) != 2 || report.Models[0].Manufacturer != "hp" || *report.Models[0].Current.Average != 3 || report.Models[0].Devices != 1 {
		t.Fatalf("models=%+v", report.Models)
	}
	if len(report.Devices) != 2 || report.Devices[0].ID != "device:fb-a" || report.Devices[0].Rating != 4 || report.Devices[0].Issue != "" || report.Devices[0].Current.Answers != 2 {
		t.Fatalf("devices=%+v", report.Devices)
	}

	b.clock.Advance(35 * 24 * time.Hour)
	if report, err = b.repo.PerformanceFeedback(ctx); err != nil || report.Current.Answers != 0 || report.Previous.Answers != 3 || len(report.Devices) != 0 {
		t.Fatalf("a month later: %+v %v", report, err)
	}

	if err := b.repo.StopFeedbackSchedule(ctx, schedule); err != nil {
		t.Fatal(err)
	}
	if got := asks("device:fb-b"); len(got) != 0 {
		t.Fatalf("asked after the schedule stopped: %+v", got)
	}
	if err := b.repo.StopFeedbackSchedule(ctx, strings.Repeat("f", 32)); !errors.Is(err, auth.ErrFeedbackSchedule) {
		t.Fatalf("stop unknown: %v", err)
	}
	if _, err := b.repo.CreateFeedbackSchedule(ctx, auth.FeedbackSchedule{EveryDays: &daily, Devices: []string{"device:unknown"}}, "iss", "admin"); !errors.Is(err, auth.ErrFeedbackDevice) {
		t.Fatalf("unknown device: %v", err)
	}
}
