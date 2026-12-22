package controller

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type hardwareIdentityRepository interface {
	AcceptHardwareIdentity(context.Context, string, contracts.HardwareIdentityV1) error
}

func handleHardwareIdentity(w http.ResponseWriter, r *http.Request, cfg MeshConfig) {
	setNoStoreHeaders(w)
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	peer, _ := r.Context().Value(meshPeerContextKey{}).(string)
	binding, status, _, ok := authenticateMeshPeer(ctx, cfg, peer)
	if !ok {
		http.Error(w, "hardware identity unavailable", status)
		return
	}
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || ct != "application/json" || r.URL.RawQuery != "" {
		http.Error(w, "invalid hardware identity request", 400)
		return
	}
	var h contracts.HardwareIdentityV1
	if status, _, ok := decodeBoundedMeshJSON(w, r, contracts.MaxHardwareIdentityBytes, &h); !ok {
		http.Error(w, "invalid hardware identity", status)
		return
	}
	repo, ok := cfg.Repository.(hardwareIdentityRepository)
	if !ok {
		http.Error(w, "hardware identity unavailable", 503)
		return
	}
	err = repo.AcceptHardwareIdentity(ctx, binding.DeviceID, h)
	switch {
	case errors.Is(err, errHardwareDenied):
		http.Error(w, "hardware identity unavailable", 403)
	case err != nil:
		http.Error(w, "hardware identity unavailable", 503)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
