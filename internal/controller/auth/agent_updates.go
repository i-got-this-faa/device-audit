package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// States of a device whose agent is older than the controller's release.
const (
	AgentUpdateWaiting  = "waiting"  // updates itself once it is approved and its turn comes
	AgentUpdateUpdating = "updating" // downloading or installing
	AgentUpdateFailed   = "failed"
	AgentUpdateManual   = "manual" // its agent cannot update itself
)

type AgentUpdateDevice struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	State   string `json:"state"`
	Reason  string `json:"reason"`
}

type AgentUpdateQuery struct {
	State, Sort   string
	Limit, Offset int
}

func parseAgentUpdateQuery(raw string) (AgentUpdateQuery, bool) {
	q := AgentUpdateQuery{Limit: 200}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return q, false
	}
	for key, v := range values {
		if len(v) != 1 || v[0] == "" {
			return q, false
		}
		switch key {
		case "state":
			switch v[0] {
			case AgentUpdateWaiting, AgentUpdateFailed, AgentUpdateUpdating, AgentUpdateManual:
				q.State = v[0]
			default:
				return q, false
			}
		case "sort":
			switch v[0] {
			case "device", "-device", "version", "-version":
				q.Sort = v[0]
			default:
				return q, false
			}
		case "limit", "offset":
			n, err := strconv.ParseUint(v[0], 10, 31)
			if err != nil {
				return q, false
			}
			if key == "limit" {
				if n == 0 || n > 200 {
					return q, false
				}
				q.Limit = int(n)
			} else {
				q.Offset = int(n)
			}
		default:
			return q, false
		}
	}
	return q, true
}

// AgentUpdateReport keeps fleet totals independent of the selected page and state.
type AgentUpdateReport struct {
	Matched         int                 `json:"matched"`
	WindowUTC       string              `json:"window_utc"`
	OutsideWindow   bool                `json:"outside_window"`
	Version         string              `json:"version"` // empty without a signed release
	Problem         string              `json:"problem"`
	Automatic       bool                `json:"automatic"`
	ApprovedVersion string              `json:"approved_version"`
	ChangedAt       *time.Time          `json:"changed_at"`
	Paused          bool                `json:"paused"`
	Current         int                 `json:"current"`
	Waiting         int                 `json:"waiting"`
	Updating        int                 `json:"updating"`
	Failed          int                 `json:"failed"`
	Manual          int                 `json:"manual"`
	Devices         []AgentUpdateDevice `json:"devices"`
}

type AgentUpdateAdmin interface {
	AgentUpdates(context.Context, AgentUpdateQuery) (AgentUpdateReport, error)
	SetAgentUpdatePolicy(ctx context.Context, automatic bool, approve string, issuer, subject string) error
	SetAgentUpdateWindow(ctx context.Context, window, issuer, subject string) error
	RetryAgentUpdates(ctx context.Context, issuer, subject string) error
}

// ErrAgentUpdateVersion means the approval names a version that this
// controller does not serve.
var ErrAgentUpdateVersion = errors.New("agent version is not available")

const agentUpdatesUnavailable = "agent updates unavailable"

func (s *Service) agentUpdateReport(w http.ResponseWriter, r *http.Request) {
	if s.agentUpdates == nil {
		http.Error(w, agentUpdatesUnavailable, 503)
		return
	}
	query, ok := parseAgentUpdateQuery(r.URL.RawQuery)
	if !ok {
		http.Error(w, "unexpected query", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	report, err := s.agentUpdates.AgentUpdates(ctx, query)
	if err != nil {
		http.Error(w, agentUpdatesUnavailable, 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

// AgentUpdateWindowValid accepts a daily UTC range or the unrestricted default.
func AgentUpdateWindowValid(window string) bool {
	if window == "" {
		return true
	}
	if len(window) != 11 || window[5] != '-' || window[:5] == window[6:] {
		return false
	}
	for _, part := range []string{window[:5], window[6:]} {
		if _, err := time.Parse("15:04", part); err != nil {
			return false
		}
	}
	return true
}

func (s *Service) setAgentUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Window    *string `json:"window_utc"`
		Automatic *bool   `json:"automatic"`
		Approve   string  `json:"approve"`
	}
	if !decodeConsoleJSON(w, r, 1<<10, &in) {
		http.Error(w, "invalid agent update settings", 400)
		return
	}
	if in.Window != nil {
		if in.Automatic != nil || in.Approve != "" || !AgentUpdateWindowValid(*in.Window) {
			http.Error(w, "send a separate daily UTC window as HH:MM-HH:MM or an empty string", 400)
			return
		}
		s.changeAgentUpdates(w, r, func(ctx context.Context, issuer, subject string) error {
			return s.agentUpdates.SetAgentUpdateWindow(ctx, *in.Window, issuer, subject)
		})
		return
	}
	if in.Automatic == nil || len(in.Approve) > 64 || *in.Automatic && in.Approve != "" {
		http.Error(w, "choose automatic updates, or turn them off and optionally approve one version", 400)
		return
	}
	s.changeAgentUpdates(w, r, func(ctx context.Context, issuer, subject string) error {
		return s.agentUpdates.SetAgentUpdatePolicy(ctx, *in.Automatic, in.Approve, issuer, subject)
	})
}

func (s *Service) retryAgentUpdates(w http.ResponseWriter, r *http.Request) {
	s.changeAgentUpdates(w, r, func(ctx context.Context, issuer, subject string) error {
		return s.agentUpdates.RetryAgentUpdates(ctx, issuer, subject)
	})
}

func (s *Service) changeAgentUpdates(w http.ResponseWriter, r *http.Request, change func(ctx context.Context, issuer, subject string) error) {
	if s.agentUpdates == nil {
		http.Error(w, agentUpdatesUnavailable, 503)
		return
	}
	issuer, subject, ok := SessionIdentity(r.Context())
	if !ok {
		http.Error(w, "session unavailable", 401)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	switch err := change(ctx, issuer, subject); {
	case errors.Is(err, ErrAgentUpdateVersion):
		http.Error(w, "this controller does not serve that version", 409)
	case err != nil:
		http.Error(w, agentUpdatesUnavailable, 503)
	default:
		w.WriteHeader(204)
	}
}
