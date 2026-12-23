package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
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

// AgentUpdateReport lists only devices that are behind, up to 200 of them.
type AgentUpdateReport struct {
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
	AgentUpdates(context.Context) (AgentUpdateReport, error)
	SetAgentUpdatePolicy(ctx context.Context, automatic bool, approve string, issuer, subject string) error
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
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	report, err := s.agentUpdates.AgentUpdates(ctx)
	if err != nil {
		http.Error(w, agentUpdatesUnavailable, 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

func (s *Service) setAgentUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Automatic *bool  `json:"automatic"`
		Approve   string `json:"approve"`
	}
	if !decodeConsoleJSON(w, r, 1<<10, &in) || in.Automatic == nil || len(in.Approve) > 64 || *in.Automatic && in.Approve != "" {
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
