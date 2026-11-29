package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

// RecommendLifecycle resolves the cited audit evidence for one device and
// applies the deterministic lifecycle policy. Evidence is read through the
// audit evidence store, so its bytes are re-checked against their digest,
// scoped to the device and refused after retention. Nothing is written.
func (s *PostgresRepository) RecommendLifecycle(ctx context.Context, request contracts.LifecycleRecommendationRequestV1) (contracts.LifecycleRecommendationV1, error) {
	if err := request.Validate(); err != nil {
		return contracts.LifecycleRecommendationV1{}, err
	}
	if _, err := s.DeviceState(ctx, request.DeviceID); err != nil {
		return contracts.LifecycleRecommendationV1{}, err
	}
	load := func(id string, kind contracts.AuditEvidenceKindV1) (contracts.AuditEvidenceV1, []byte, error) {
		meta, content, err := s.AuditEvidenceContent(ctx, id, request.DeviceID)
		if err != nil {
			return meta, nil, err
		}
		if meta.Kind != kind {
			return meta, nil, contracts.LifecycleRejectionEvidenceKind
		}
		return meta, content, nil
	}
	in := lifecycle.Input{DeploymentID: s.deploymentID, Request: request, Now: s.now().UTC()}
	if id := request.TelemetryEvidenceID; id != nil {
		meta, content, err := load(*id, contracts.AuditEvidenceTelemetry)
		if err != nil {
			return contracts.LifecycleRecommendationV1{}, err
		}
		var envelope contracts.EvidenceEnvelopeV1
		if json.Unmarshal(content, &envelope) != nil || envelope.DeviceID != request.DeviceID {
			return contracts.LifecycleRecommendationV1{}, contracts.LifecycleRejectionEvidenceInvalid
		}
		in.Telemetry = &lifecycle.TelemetryEvidence{EvidenceID: meta.EvidenceID, SHA256: meta.SHA256,
			PayloadSchemaVersion: envelope.PayloadSchemaVersion, PayloadSHA256: envelope.PayloadSHA256}
	}
	if id := request.PredictionEvidenceID; id != nil {
		meta, content, err := load(*id, contracts.AuditEvidencePrediction)
		if err != nil {
			return contracts.LifecycleRecommendationV1{}, err
		}
		var prediction contracts.PredictionV2
		if json.Unmarshal(content, &prediction) != nil || prediction.Validate() != nil || prediction.DeviceID != request.DeviceID {
			return contracts.LifecycleRecommendationV1{}, contracts.LifecycleRejectionEvidenceInvalid
		}
		in.Prediction = &lifecycle.PredictionEvidence{EvidenceID: meta.EvidenceID, SHA256: meta.SHA256, Prediction: prediction}
	}
	for _, id := range request.DiagnosticEvidenceIDs {
		meta, content, err := load(id, contracts.AuditEvidenceDiagnostic)
		if err != nil {
			return contracts.LifecycleRecommendationV1{}, err
		}
		var result contracts.DiagnosticResultV1
		if json.Unmarshal(content, &result) != nil || result.DeviceID != request.DeviceID {
			return contracts.LifecycleRecommendationV1{}, contracts.LifecycleRejectionEvidenceInvalid
		}
		in.Diagnostics = append(in.Diagnostics, lifecycle.DiagnosticEvidence{EvidenceID: meta.EvidenceID, SHA256: meta.SHA256, State: result.State})
	}
	return lifecycle.Recommend(in)
}

func lifecycleRecommendationStatus(err error) (int, string) {
	var rejection contracts.LifecycleRecommendationRejection
	if errors.As(err, &rejection) {
		switch rejection {
		case contracts.LifecycleRejectionEvidenceKind:
			return http.StatusConflict, string(rejection)
		case contracts.LifecycleRejectionEvidenceInvalid:
			return http.StatusInternalServerError, string(rejection)
		}
		return http.StatusBadRequest, string(rejection)
	}
	var evidenceRejection contracts.AuditEvidenceRejection
	if errors.As(err, &evidenceRejection) {
		return auditEvidenceStatus(err)
	}
	switch {
	case errors.Is(err, ErrDeviceStateScope):
		return http.StatusForbidden, "selected deployment is not available"
	case errors.Is(err, ErrDeviceStateInvalid):
		return http.StatusBadRequest, string(contracts.LifecycleRejectionInvalidRequest)
	case errors.Is(err, ErrRepositoryNotFound):
		return http.StatusNotFound, "device not found"
	}
	return http.StatusServiceUnavailable, "lifecycle recommendation unavailable"
}

// recommendLifecycle serves POST /console/api/devices/{id}/lifecycle-recommendations.
// The path device must match the request body's device.
func (s *DeviceStateService) recommendLifecycle(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	invalid := func() {
		http.Error(w, string(contracts.LifecycleRejectionInvalidRequest), http.StatusBadRequest)
	}
	if _, err := parseScopedQuery(r, s.repository.deploymentID, false); err != nil {
		status, text := lifecycleRecommendationStatus(err)
		http.Error(w, text, status)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		invalid()
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	var request contracts.LifecycleRecommendationRequestV1
	if err := decoder.Decode(&request); err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		invalid()
		return
	}
	if decoder.Decode(&struct{}{}) != io.EOF || request.DeviceID != r.PathValue("id") {
		invalid()
		return
	}
	recommendation, err := s.repository.RecommendLifecycle(r.Context(), request)
	if err != nil {
		status, text := lifecycleRecommendationStatus(err)
		http.Error(w, text, status)
		return
	}
	writeJSON(w, http.StatusOK, recommendation)
}
