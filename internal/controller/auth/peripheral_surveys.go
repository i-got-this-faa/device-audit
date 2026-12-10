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

	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

type SurveyAdmin interface {
	CreatePeripheralSurvey(context.Context, []string, int) (peripherals.Assignment, error)
	ListPeripheralSurveys(context.Context) ([]peripherals.Campaign, error)
}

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

func (s *Service) createPeripheralSurvey(w http.ResponseWriter, r *http.Request) {
	if s.surveys == nil {
		http.Error(w, "survey storage unavailable", 503)
		return
	}
	var input struct {
		Devices []string `json:"devices"`
		Days    int      `json:"days"`
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if ct != "application/json" || r.URL.RawQuery != "" || dec.Decode(&input) != nil ||
		dec.Decode(&struct{}{}) != io.EOF || len(input.Devices) < 1 || len(input.Devices) > 100 || input.Days < 1 || input.Days > 30 {
		http.Error(w, "select 1–100 devices and a survey duration of 1–30 days", 400)
		return
	}
	seen := map[string]bool{}
	for _, id := range input.Devices {
		if seen[id] || !surveyDeviceID.MatchString(id) {
			http.Error(w, "invalid or repeated device ID", 400)
			return
		}
		seen[id] = true
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	out, err := s.surveys.CreatePeripheralSurvey(ctx, input.Devices, input.Days)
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
	_ = json.NewEncoder(w).Encode(out)
}
