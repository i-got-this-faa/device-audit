package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

type peripheralSurveyRepository interface {
	ActivePeripheralSurvey(context.Context, string) (*peripherals.Assignment, error)
	AcceptPeripheralSurvey(context.Context, string, peripherals.Submission) (bool, error)
}

func handlePeripheralSurvey(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
	binding, status, _, ok := authenticateMeshPeer(ctx, cfg, peer)
	if !ok {
		http.Error(w, "survey endpoint unavailable", status)
		return
	}
	repo, ok := cfg.Repository.(peripheralSurveyRepository)
	if !ok {
		http.Error(w, "survey storage unavailable", 503)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", 400)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		assignment, err := repo.ActivePeripheralSurvey(ctx, binding.DeviceID)
		if err != nil {
			http.Error(w, "survey storage unavailable", 503)
			return
		}
		if assignment == nil {
			w.WriteHeader(204)
			return
		}
		writeJSON(w, 200, assignment)
		return
	}
	var in peripherals.Submission
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if ct != "application/json" || dec.Decode(&in) != nil || dec.Decode(&struct{}{}) != io.EOF || in.Validate() != nil {
		http.Error(w, "invalid peripheral survey response", 400)
		return
	}
	created, err := repo.AcceptPeripheralSurvey(ctx, binding.DeviceID, in)
	switch {
	case errors.Is(err, errSurveyUnavailable):
		http.Error(w, "survey not available", 404)
	case errors.Is(err, errSurveyConflict):
		http.Error(w, "survey already answered", 409)
	case err != nil:
		http.Error(w, "survey storage unavailable", 503)
	case created:
		w.WriteHeader(201)
	default:
		w.WriteHeader(204)
	}
}
