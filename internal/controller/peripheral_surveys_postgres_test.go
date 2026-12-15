package controller

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

func TestPeripheralSurveyPostgresEnrollmentAndTrends(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	for _, id := range []string{"endpoint:survey-one", "endpoint:survey-two", "endpoint:survey-other"} {
		keys := newEnrollmentKeys(t)
		token := b.issue(t, id)
		challenge := b.challenge(t, token, keys)
		b.submit(t, token, admissionForChallenge(t, b.clock, challenge, keys), http.StatusCreated)
	}
	cycles, err := b.repo.CreatePeripheralSurvey(ctx, peripherals.Schedule{DeviceIDs: []string{"endpoint:survey-one", "endpoint:survey-two"}, Days: 2, Cycles: 2, IntervalDays: 7})
	if err != nil || len(cycles) != 2 || !cycles[1].OpensAt.Equal(cycles[0].OpensAt.Add(7*24*time.Hour)) || cycles[0].DeferHours != peripherals.DefaultDeferHours {
		t.Fatalf("cycles=%+v err=%v", cycles, err)
	}
	a := cycles[0]
	assignment, err := b.repo.ActivePeripheralSurvey(ctx, "endpoint:survey-one")
	if err != nil || assignment == nil || assignment.SurveyID != a.SurveyID {
		t.Fatalf("assignment=%+v %v", assignment, err)
	}
	one := peripherals.Submission{SchemaVersion: peripherals.SubmissionVersion, SurveyID: a.SurveyID, ResponseID: strings.Repeat("b", 32), Monitor: peripherals.NotWorking, Keyboard: peripherals.Working, Mouse: peripherals.NotSure}
	if _, err := b.repo.AcceptPeripheralSurvey(ctx, "endpoint:survey-other", one); !errors.Is(err, errSurveyUnavailable) {
		t.Fatalf("ineligible device: %v", err)
	}
	if created, err := b.repo.AcceptPeripheralSurvey(ctx, "endpoint:survey-one", one); err != nil || !created {
		t.Fatalf("created=%t err=%v", created, err)
	}
	if assignment, err := b.repo.ActivePeripheralSurvey(ctx, "endpoint:survey-one"); err != nil || assignment != nil {
		t.Fatalf("answered survey still active: %+v %v", assignment, err)
	}
	b.clock.Advance(72 * time.Hour)
	if created, err := b.repo.AcceptPeripheralSurvey(ctx, "endpoint:survey-one", one); err != nil || created {
		t.Fatalf("retry created=%t err=%v", created, err)
	}
	if _, err := b.repo.AcceptPeripheralSurvey(ctx, "endpoint:survey-two", one); !errors.Is(err, errSurveyUnavailable) {
		t.Fatalf("late device: %v", err)
	}
	one.Monitor = peripherals.Working
	if _, err := b.repo.AcceptPeripheralSurvey(ctx, "endpoint:survey-one", one); !errors.Is(err, errSurveyConflict) {
		t.Fatalf("conflicting retry: %v", err)
	}
	campaigns, err := b.repo.ListPeripheralSurveys(ctx)
	if err != nil || len(campaigns) != 2 {
		t.Fatalf("campaigns=%+v err=%v", campaigns, err)
	}
	if campaigns[0].SurveyID != cycles[1].SurveyID || campaigns[0].Trend.EligibleDevices != 2 || campaigns[0].Trend.ResponseRatePercent != nil {
		t.Fatalf("scheduled cycle summary: %+v", campaigns[0])
	}
	trend := campaigns[1].Trend
	if trend.EligibleDevices != 2 || trend.RespondedDevices != 1 || trend.Nonrespondents != 1 || trend.Monitor.NotWorking != 1 || trend.Mouse.NotSure != 1 {
		t.Fatalf("unexpected survey trend: %+v", trend)
	}

	// A reported problem stays review_required until an administrator
	// decides; an unreported peripheral is unknown, never healthy.
	_, rec, err := b.repo.peripheralLifecycle(ctx, "endpoint:survey-one")
	if err != nil || rec.Validate() != nil || rec.Peripherals[0].Status != contracts.PeripheralStatusReviewRequired || rec.Peripherals[2].Status != contracts.PeripheralStatusUnknown {
		t.Fatalf("recommendations=%+v err=%v", rec, err)
	}
	review := contracts.PeripheralReviewV1{SchemaVersion: contracts.PeripheralReviewV1Version, DeviceID: "endpoint:survey-one", SurveyID: a.SurveyID, Peripheral: "monitor", Decision: contracts.PeripheralDecisionReplace}
	if created, err := b.repo.RecordPeripheralReview(ctx, review, "issuer", "admin"); err != nil || !created {
		t.Fatalf("review created=%t err=%v", created, err)
	}
	if created, err := b.repo.RecordPeripheralReview(ctx, review, "issuer", "admin"); err != nil || created {
		t.Fatalf("identical review created=%t err=%v", created, err)
	}
	other := review
	other.Decision = contracts.PeripheralDecisionRepair
	if _, err := b.repo.RecordPeripheralReview(ctx, other, "issuer", "admin"); !errors.Is(err, auth.ErrSurveyReviewConflict) {
		t.Fatalf("conflicting review: %v", err)
	}
	other.Peripheral = "keyboard"
	if _, err := b.repo.RecordPeripheralReview(ctx, other, "issuer", "admin"); !errors.Is(err, auth.ErrSurveyReviewProblem) {
		t.Fatalf("review of working keyboard: %v", err)
	}
	other.DeviceID = "endpoint:survey-two"
	if _, err := b.repo.RecordPeripheralReview(ctx, other, "issuer", "admin"); !errors.Is(err, auth.ErrSurveyReviewTarget) {
		t.Fatalf("review without response: %v", err)
	}
	if _, rec, err = b.repo.peripheralLifecycle(ctx, "endpoint:survey-one"); err != nil || rec.Peripherals[0].Status != contracts.PeripheralStatusReplace {
		t.Fatalf("reviewed recommendations=%+v err=%v", rec, err)
	}

	// The second cycle opens on schedule and accepts a v2 answer with a time.
	b.clock.Advance(4 * 24 * time.Hour)
	next, err := b.repo.ActivePeripheralSurvey(ctx, "endpoint:survey-one")
	if err != nil || next == nil || next.SurveyID != cycles[1].SurveyID {
		t.Fatalf("second cycle=%+v err=%v", next, err)
	}
	two := peripherals.Submission{SchemaVersion: peripherals.SubmissionV2Version, SurveyID: next.SurveyID, ResponseID: strings.Repeat("c", 32),
		Monitor: peripherals.Working, Keyboard: peripherals.Intermittent, KeyboardObserved: peripherals.ObservedPastWeek, Mouse: peripherals.Working}
	if created, err := b.repo.AcceptPeripheralSurvey(ctx, "endpoint:survey-one", two); err != nil || !created {
		t.Fatalf("v2 created=%t err=%v", created, err)
	}
	history, rec, err := b.repo.peripheralLifecycle(ctx, "endpoint:survey-one")
	if err != nil || len(history) != 2 || rec.Peripherals[0].Status != contracts.PeripheralStatusReportedWorking ||
		rec.Peripherals[1].Status != contracts.PeripheralStatusReviewRequired || rec.Peripherals[1].Observed != "past_week" {
		t.Fatalf("history=%+v recommendations=%+v err=%v", history, rec, err)
	}
}

func TestPeripheralSurveyPostgresCooldownHidesOverlappingCampaign(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	keys := newEnrollmentKeys(t)
	token := b.issue(t, "endpoint:cooldown")
	b.submit(t, token, admissionForChallenge(t, b.clock, b.challenge(t, token, keys), keys), http.StatusCreated)
	first, err := b.repo.CreatePeripheralSurvey(ctx, peripherals.Schedule{DeviceIDs: []string{"endpoint:cooldown"}, Days: 3})
	if err != nil {
		t.Fatal(err)
	}
	answer := peripherals.Submission{SchemaVersion: peripherals.SubmissionVersion, SurveyID: first[0].SurveyID, ResponseID: strings.Repeat("d", 32),
		Monitor: peripherals.Working, Keyboard: peripherals.Working, Mouse: peripherals.Working}
	if _, err := b.repo.AcceptPeripheralSurvey(ctx, "endpoint:cooldown", answer); err != nil {
		t.Fatal(err)
	}
	from, until := 22, 7
	if _, err := b.repo.CreatePeripheralSurvey(ctx, peripherals.Schedule{DeviceIDs: []string{"endpoint:cooldown"}, Days: 3, CooldownDays: 2, QuietFrom: &from, QuietUntil: &until, DeferHours: 4}); err != nil {
		t.Fatal(err)
	}
	if a, err := b.repo.ActivePeripheralSurvey(ctx, "endpoint:cooldown"); err != nil || a != nil {
		t.Fatalf("cooldown ignored: %+v %v", a, err)
	}
	b.clock.Advance(49 * time.Hour)
	a, err := b.repo.ActivePeripheralSurvey(ctx, "endpoint:cooldown")
	if err != nil || a == nil || a.QuietFrom == nil || *a.QuietFrom != 22 || *a.QuietUntil != 7 || a.DeferHours != 4 {
		t.Fatalf("after cooldown: %+v %v", a, err)
	}
}
