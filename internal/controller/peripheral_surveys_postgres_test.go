package controller

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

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
	a, err := b.repo.CreatePeripheralSurvey(ctx, []string{"endpoint:survey-one", "endpoint:survey-two"}, 2)
	if err != nil {
		t.Fatal(err)
	}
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
	if err != nil || len(campaigns) != 1 {
		t.Fatalf("campaigns=%+v err=%v", campaigns, err)
	}
	trend := campaigns[0].Trend
	if trend.EligibleDevices != 2 || trend.RespondedDevices != 1 || trend.Nonrespondents != 1 || trend.Monitor.NotWorking != 1 || trend.Mouse.NotSure != 1 {
		t.Fatalf("unexpected survey trend: %+v", trend)
	}
}
