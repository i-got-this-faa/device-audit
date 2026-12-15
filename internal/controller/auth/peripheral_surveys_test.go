package auth

import (
	"context"
	"strings"
	"testing"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

type reviewSurveyRepo struct {
	SurveyAdmin
	schedule         peripherals.Schedule
	review           *contracts.PeripheralReviewV1
	issuer, reviewer string
}

func (r *reviewSurveyRepo) CreatePeripheralSurvey(_ context.Context, s peripherals.Schedule) ([]peripherals.Assignment, error) {
	r.schedule = s
	return []peripherals.Assignment{{SurveyID: strings.Repeat("a", 32)}, {SurveyID: strings.Repeat("b", 32)}}, nil
}

func (r *reviewSurveyRepo) RecordPeripheralReview(_ context.Context, in contracts.PeripheralReviewV1, issuer, subject string) (bool, error) {
	if r.review != nil {
		if r.review.Decision != in.Decision {
			return false, ErrSurveyReviewConflict
		}
		return false, nil
	}
	if in.Peripheral == "keyboard" {
		return false, ErrSurveyReviewProblem
	}
	if in.DeviceID == "endpoint:missing" {
		return false, ErrSurveyReviewTarget
	}
	r.review, r.issuer, r.reviewer = &in, issuer, subject
	return true, nil
}

func TestPeripheralSurveyScheduleAndReview(t *testing.T) {
	s, store, clock, _ := newMiddlewareService(t)
	repo := &reviewSurveyRepo{}
	s.surveys = repo
	testServer := newTestServer(t, s)
	admin, adminCSRF := addSession(t, store, clock, "admin:survey-review", RoleAdmin)
	viewer, viewerCSRF := addSession(t, store, clock, "viewer:survey-review", RoleViewer)
	client := noRedirectClient()
	call := func(path, sessionID, csrf, body string, want int) string {
		t.Helper()
		res := request(t, client, testServer.URL+path, "POST", body, map[string]string{
			"Origin": "https://console.example.test", "Accept": "application/json", "Content-Type": "application/json", "X-CSRF-Token": csrf,
		}, sessionID)
		defer res.Body.Close()
		got := readBody(res)
		if res.StatusCode != want {
			t.Fatalf("%s %s: got %d (%s), want %d", path, body, res.StatusCode, got, want)
		}
		return got
	}
	const create = "/console/api/peripheral-surveys"
	got := call(create, admin, adminCSRF, `{"devices":["endpoint:a"],"days":3,"cycles":2,"interval_days":14,"quiet_from":21,"quiet_until":7,"defer_hours":6,"cooldown_days":10}`, 201)
	if !strings.Contains(got, `"cycles":[`) || repo.schedule.Cycles != 2 || repo.schedule.IntervalDays != 14 || *repo.schedule.QuietFrom != 21 ||
		repo.schedule.DeferHours != 6 || repo.schedule.CooldownDays != 10 {
		t.Fatalf("schedule=%+v reply=%s", repo.schedule, got)
	}
	call(create, admin, adminCSRF, `{"devices":["endpoint:a"],"days":7,"cycles":2,"interval_days":3}`, 400)
	call(create, admin, adminCSRF, `{"devices":["endpoint:a"],"days":7,"quiet_from":3}`, 400)

	const reviews = "/console/api/peripheral-surveys/reviews"
	body := `{"schema_version":"device-audit.peripheral-review.v1","device_id":"endpoint:a","survey_id":"` + strings.Repeat("a", 32) + `","peripheral":"monitor","decision":"replace"}`
	call(reviews, viewer, viewerCSRF, body, 403)
	call(reviews, admin, "wrong", body, 403)
	call(reviews, admin, adminCSRF, strings.Replace(body, `"decision"`, `"reviewer":"someone","decision"`, 1), 400)
	call(reviews, admin, adminCSRF, strings.Replace(body, "monitor", "webcam", 1), 400)
	call(reviews, admin, adminCSRF, strings.Replace(body, "endpoint:a", "endpoint:missing", 1), 404)
	call(reviews, admin, adminCSRF, strings.Replace(body, "monitor", "keyboard", 1), 422)
	call(reviews, admin, adminCSRF, body, 201)
	if repo.reviewer != "admin:survey-review" || repo.issuer == "" {
		t.Fatalf("reviewer=%q issuer=%q", repo.reviewer, repo.issuer)
	}
	call(reviews, admin, adminCSRF, body, 204)
	call(reviews, admin, adminCSRF, strings.Replace(body, "replace", "repair", 1), 409)
}
