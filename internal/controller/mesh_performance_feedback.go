package controller

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type feedbackRepository interface {
	FeedbackAsks(context.Context, string) ([]contracts.PerformanceFeedbackAskV1, error)
	AcceptFeedback(context.Context, string, contracts.PerformanceFeedbackAnswerV1) (bool, error)
}

func handlePerformanceFeedback(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	setNoStoreHeaders(w)
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
	binding, status, _, ok := authenticateMeshPeer(ctx, cfg, peer)
	if !ok {
		http.Error(w, "performance feedback unavailable", status)
		return
	}
	repo, ok := cfg.Repository.(feedbackRepository)
	if !ok {
		http.Error(w, "performance feedback unavailable", 503)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", 400)
		return
	}
	if r.Method != http.MethodPost {
		asks, err := repo.FeedbackAsks(ctx, binding.DeviceID)
		if err != nil {
			http.Error(w, "performance feedback unavailable", 503)
			return
		}
		writeJSON(w, 200, contracts.PerformanceFeedbackAsksV1{SchemaVersion: contracts.PerformanceFeedbackAsksV1Version, Asks: asks})
		return
	}
	var in contracts.PerformanceFeedbackAnswerV1
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" {
		http.Error(w, "invalid performance feedback", 400)
		return
	}
	if status, _, ok := decodeBoundedMeshJSON(w, r, 2048, &in); !ok {
		http.Error(w, "invalid performance feedback", status)
		return
	}
	created, err := repo.AcceptFeedback(ctx, binding.DeviceID, in)
	switch {
	case errors.Is(err, contracts.ErrInvalidPerformanceFeedback):
		http.Error(w, "invalid performance feedback", 400)
	case errors.Is(err, errSurveyUnavailable):
		http.Error(w, "feedback is no longer open", 404)
	case errors.Is(err, errSurveyConflict):
		http.Error(w, "feedback already answered", 409)
	case err != nil:
		http.Error(w, "performance feedback unavailable", 503)
	case created:
		w.WriteHeader(201)
	default:
		w.WriteHeader(204)
	}
}
