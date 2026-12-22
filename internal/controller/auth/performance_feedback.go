package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// FeedbackSchedule is one administrator request to ask users for a rating.
// EveryDays nil asks once, until ClosesAt.
type FeedbackSchedule struct {
	ID         string     `json:"id"`
	EveryDays  *int       `json:"every_days"`
	Times      []string   `json:"times"`
	AllDevices bool       `json:"all_devices"`
	Devices    []string   `json:"-"`
	CreatedAt  time.Time  `json:"created_at"`
	ClosesAt   *time.Time `json:"closes_at"`
	// Eligible and Answered describe the current round.
	Eligible int `json:"eligible"`
	Answered int `json:"answered"`
}

// FeedbackSummary counts ratings 1 to 5. Average is null without answers.
type FeedbackSummary struct {
	Answers int      `json:"answers"`
	Average *float64 `json:"average"`
	Ratings [5]int   `json:"ratings"`
}

func (s *FeedbackSummary) Add(rating int) {
	s.Ratings[rating-1]++
	s.Answers++
	total := 0
	for i, n := range s.Ratings {
		total += (i + 1) * n
	}
	average := float64(total) / float64(s.Answers)
	s.Average = &average
}

type FeedbackModel struct {
	Manufacturer string          `json:"manufacturer"`
	Model        string          `json:"model"`
	Devices      int             `json:"devices"`
	Current      FeedbackSummary `json:"current"`
	Previous     FeedbackSummary `json:"previous"`
}

// FeedbackDevice carries a device's latest answer and its 30-day summary.
type FeedbackDevice struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Manufacturer string          `json:"manufacturer"`
	Model        string          `json:"model"`
	Rating       int             `json:"rating"`
	Issue        string          `json:"issue"`
	ReceivedAt   time.Time       `json:"received_at"`
	Current      FeedbackSummary `json:"current"`
}

type FeedbackReport struct {
	Schedules []FeedbackSchedule `json:"schedules"`
	Current   FeedbackSummary    `json:"current"`
	Previous  FeedbackSummary    `json:"previous"`
	Issues    map[string]int     `json:"issues"`
	Models    []FeedbackModel    `json:"models"`
	Devices   []FeedbackDevice   `json:"devices"`
}

type FeedbackAdmin interface {
	PerformanceFeedback(context.Context) (FeedbackReport, error)
	CreateFeedbackSchedule(ctx context.Context, schedule FeedbackSchedule, issuer, subject string) (string, error)
	StopFeedbackSchedule(ctx context.Context, id string) error
}

var (
	ErrFeedbackDevice   = errors.New("feedback device is not active")
	ErrFeedbackSchedule = errors.New("feedback schedule not found")
	ErrFeedbackLimit    = errors.New("too many active feedback schedules")
)

func (s *Service) performanceFeedback(w http.ResponseWriter, r *http.Request) {
	if s.feedback == nil {
		http.Error(w, "feedback storage unavailable", 503)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	report, err := s.feedback.PerformanceFeedback(ctx)
	if err != nil {
		http.Error(w, "feedback storage unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

func (s *Service) createFeedbackSchedule(w http.ResponseWriter, r *http.Request) {
	if s.feedback == nil {
		http.Error(w, "feedback storage unavailable", 503)
		return
	}
	var in struct {
		AllDevices bool     `json:"all_devices"`
		Devices    []string `json:"devices"`
		EveryDays  *int     `json:"every_days"`
		Times      []string `json:"times"`
		OpenHours  int      `json:"open_hours"`
	}
	const limits = "select all devices or 1 to 100 unique devices; repeat every 1 to 90 days with up to 6 different HH:MM times, or ask once for 1 to 168 hours"
	if !decodeConsoleJSON(w, r, 16<<10, &in) || in.AllDevices != (len(in.Devices) == 0) || len(in.Devices) > 100 || !contracts.ValidFeedbackTimes(in.Times) {
		http.Error(w, limits, 400)
		return
	}
	for i, id := range in.Devices {
		if !surveyDeviceID.MatchString(id) || slices.Contains(in.Devices[:i], id) {
			http.Error(w, limits, 400)
			return
		}
	}
	schedule := FeedbackSchedule{EveryDays: in.EveryDays, Times: slices.Clone(in.Times), AllDevices: in.AllDevices, Devices: in.Devices, CreatedAt: s.now().UTC()}
	if in.EveryDays != nil {
		if *in.EveryDays < 1 || *in.EveryDays > 90 || in.OpenHours != 0 {
			http.Error(w, limits, 400)
			return
		}
	} else {
		if in.OpenHours < 1 || in.OpenHours > 168 || len(in.Times) != 0 {
			http.Error(w, limits, 400)
			return
		}
		closes := schedule.CreatedAt.Add(time.Duration(in.OpenHours) * time.Hour)
		schedule.ClosesAt = &closes
	}
	issuer, subject, ok := SessionIdentity(r.Context())
	if !ok {
		http.Error(w, "session unavailable", 401)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	id, err := s.feedback.CreateFeedbackSchedule(ctx, schedule, issuer, subject)
	switch {
	case errors.Is(err, ErrFeedbackDevice):
		http.Error(w, "one or more devices are not active", 422)
	case errors.Is(err, ErrFeedbackLimit):
		http.Error(w, "stop a schedule before you add another", 409)
	case err != nil:
		http.Error(w, "feedback storage unavailable", 503)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
	}
}

func (s *Service) stopFeedbackSchedule(w http.ResponseWriter, r *http.Request) {
	if s.feedback == nil {
		http.Error(w, "feedback storage unavailable", 503)
		return
	}
	var in struct {
		ID string `json:"id"`
	}
	if !decodeConsoleJSON(w, r, 1024, &in) || len(in.ID) != 32 || strings.Trim(in.ID, "0123456789abcdef") != "" {
		http.Error(w, "invalid feedback schedule", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	switch err := s.feedback.StopFeedbackSchedule(ctx, in.ID); {
	case errors.Is(err, ErrFeedbackSchedule):
		http.Error(w, "feedback schedule not found", 404)
	case err != nil:
		http.Error(w, "feedback storage unavailable", 503)
	default:
		w.WriteHeader(204)
	}
}
