package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/assistant"
)

// FleetAssistant receives only a validated question and an aggregate read
// model. It cannot execute a console action or access the controller store.
type FleetAssistant interface {
	Explain(context.Context, string, assistant.FleetSummary) (assistant.Explanation, error)
}

func (s *Service) assistantStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Enabled bool `json:"enabled"`
	}{s.assistant != nil && s.devices != nil})
}

func (s *Service) askAssistant(w http.ResponseWriter, r *http.Request) {
	if s.assistant == nil || s.devices == nil {
		http.Error(w, "fleet assistant is disabled", http.StatusServiceUnavailable)
		return
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" || r.URL.RawQuery != "" {
		http.Error(w, "expected a JSON question", http.StatusBadRequest)
		return
	}
	var input struct {
		Question string `json:"question"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(&struct{}{}) != io.EOF ||
		strings.TrimSpace(input.Question) == "" || len(strings.TrimSpace(input.Question)) > 2000 {
		http.Error(w, "invalid question", http.StatusBadRequest)
		return
	}
	// The controller's write timeout is 10s. Bound the combined lookup and
	// provider call so a slow dependency can return a useful refusal.
	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()
	now := s.now().UTC()
	view, err := webconsole.Overview(ctx, s.devices, false, now)
	if err != nil {
		http.Error(w, "fleet data unavailable", http.StatusServiceUnavailable)
		return
	}
	summary := assistant.FleetSummary{
		EvaluatedAt: now, Total: view.Total, Partial: view.Partial,
		FixtureDevices: view.FixtureCount, Critical: view.Condition.Critical,
		Degraded: view.Condition.Degraded, ConditionUnknown: view.Condition.UnknownTotal,
	}
	for _, count := range view.Counts {
		switch count.State {
		case webconsole.FreshnessCurrent:
			summary.Current = count.Count
		case webconsole.FreshnessStale:
			summary.Stale = count.Count
		case webconsole.FreshnessOffline:
			summary.Offline = count.Count
		case webconsole.FreshnessNoSample:
			summary.NoSample = count.Count
		case webconsole.FreshnessRevoked:
			summary.Revoked = count.Count
		}
	}
	answer, err := s.assistant.Explain(ctx, input.Question, summary)
	if err != nil {
		switch {
		case errors.Is(err, assistant.ErrQuestion):
			http.Error(w, "invalid question", http.StatusBadRequest)
		case errors.Is(err, assistant.ErrBusy):
			http.Error(w, "fleet assistant busy", http.StatusTooManyRequests)
		default:
			http.Error(w, "fleet explanation unavailable", http.StatusBadGateway)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}
