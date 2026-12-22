package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

type SurveyAdmin interface {
	CreatePeripheralSurvey(context.Context, peripherals.Schedule) ([]peripherals.Assignment, error)
	ListPeripheralSurveys(context.Context) ([]peripherals.Campaign, error)
	RecordPeripheralReview(ctx context.Context, review contracts.PeripheralReviewV1, issuer, subject string) (bool, error)
}

// Review storage reports these through errors.Is so the handler can map them
// without importing the controller package.
var (
	ErrSurveyReviewTarget   = errors.New("survey response not found")
	ErrSurveyReviewConflict = errors.New("peripheral already reviewed")
	ErrSurveyReviewProblem  = errors.New("only a reported problem can be reviewed")
)

var surveyDeviceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func (s *Service) listPeripheralSurveys(w http.ResponseWriter, r *http.Request) {
	if s.surveys == nil {
		http.Error(w, "survey storage unavailable", 503)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	out, err := s.surveys.ListPeripheralSurveys(ctx)
	if err != nil {
		http.Error(w, "survey storage unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func decodeConsoleJSON(w http.ResponseWriter, r *http.Request, limit int64, into any) bool {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	return ct == "application/json" && r.URL.RawQuery == "" && dec.Decode(into) == nil && dec.Decode(&struct{}{}) == io.EOF
}

func (s *Service) createPeripheralSurvey(w http.ResponseWriter, r *http.Request) {
	if s.surveys == nil {
		http.Error(w, "survey storage unavailable", 503)
		return
	}
	var input struct {
		Devices      []string `json:"devices"`
		Days         int      `json:"days"`
		Cycles       int      `json:"cycles,omitempty"`
		IntervalDays int      `json:"interval_days,omitempty"`
		QuietFrom    *int     `json:"quiet_from,omitempty"`
		QuietUntil   *int     `json:"quiet_until,omitempty"`
		DeferHours   int      `json:"defer_hours,omitempty"`
		CooldownDays int      `json:"cooldown_days,omitempty"`
	}
	if !decodeConsoleJSON(w, r, 16<<10, &input) {
		http.Error(w, "invalid survey request", 400)
		return
	}
	schedule, err := peripherals.Schedule{DeviceIDs: input.Devices, Days: input.Days, Cycles: input.Cycles, IntervalDays: input.IntervalDays,
		QuietFrom: input.QuietFrom, QuietUntil: input.QuietUntil, DeferHours: input.DeferHours, CooldownDays: input.CooldownDays}.Normalize()
	if err != nil {
		http.Error(w, "select 1–100 unique devices, 1–30 days, 1–12 cycles at least that many days apart (at most 90), both or neither quiet hour (0–23), 1–72 defer hours and 0–90 cooldown days", 400)
		return
	}
	for _, id := range schedule.DeviceIDs {
		if !surveyDeviceID.MatchString(id) {
			http.Error(w, "invalid device ID", 400)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	out, err := s.surveys.CreatePeripheralSurvey(ctx, schedule)
	if errors.Is(err, peripherals.ErrIneligibleDevice) {
		http.Error(w, "cohort contains an unavailable device", 422)
		return
	}
	if err != nil {
		http.Error(w, "survey setup unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(201)
	_ = json.NewEncoder(w).Encode(struct {
		Cycles []peripherals.Assignment `json:"cycles"`
	}{out})
}

// reviewPeripheralSurvey records an administrator's decision about one
// self-reported peripheral problem. The reviewer is the session identity.
func (s *Service) reviewPeripheralSurvey(w http.ResponseWriter, r *http.Request) {
	if s.surveys == nil {
		http.Error(w, "survey storage unavailable", 503)
		return
	}
	var in contracts.PeripheralReviewV1
	if !decodeConsoleJSON(w, r, 2048, &in) || in.Validate() != nil || !surveyDeviceID.MatchString(in.DeviceID) {
		http.Error(w, "invalid peripheral review", 400)
		return
	}
	issuer, subject, ok := SessionIdentity(r.Context())
	if !ok {
		http.Error(w, "session unavailable", 401)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	created, err := s.surveys.RecordPeripheralReview(ctx, in, issuer, subject)
	switch {
	case errors.Is(err, ErrSurveyReviewTarget):
		http.Error(w, "survey response not found", 404)
	case errors.Is(err, ErrSurveyReviewConflict):
		http.Error(w, "peripheral already reviewed with a different decision", 409)
	case errors.Is(err, ErrSurveyReviewProblem):
		http.Error(w, "only a reported problem can be reviewed", 422)
	case err != nil:
		http.Error(w, "survey storage unavailable", 503)
	case created:
		w.WriteHeader(201)
	default:
		w.WriteHeader(204)
	}
}
