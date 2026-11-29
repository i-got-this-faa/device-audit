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

// AssessSustainability applies device-sustainability.v1 (LIF02 #121) to one
// enrolled device's scenario with the configured factor set. A nil factor set
// yields insufficient_evidence, never a default factor. Nothing is written.
func (s *PostgresRepository) AssessSustainability(ctx context.Context, factors *lifecycle.FactorSet, request contracts.SustainabilityAssessmentRequestV1) (contracts.SustainabilityAssessmentV1, error) {
	if err := request.Validate(); err != nil {
		return contracts.SustainabilityAssessmentV1{}, err
	}
	if _, err := s.DeviceState(ctx, request.DeviceID); err != nil {
		return contracts.SustainabilityAssessmentV1{}, err
	}
	return lifecycle.AssessSustainability(factors, request, s.now().UTC())
}

// UseSustainabilityFactors sets the operator factor set for assessments.
func (s *DeviceStateService) UseSustainabilityFactors(factors *lifecycle.FactorSet) {
	s.sustainability = factors
}

// assessSustainability serves POST /console/api/devices/{id}/sustainability-assessments.
func (s *DeviceStateService) assessSustainability(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	invalid := func() {
		http.Error(w, string(contracts.SustainabilityRejectionInvalidRequest), http.StatusBadRequest)
	}
	if _, err := parseScopedQuery(r, s.repository.deploymentID, false); err != nil {
		if errors.Is(err, ErrDeviceStateScope) {
			http.Error(w, "selected deployment is not available", http.StatusForbidden)
			return
		}
		invalid()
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
	var request contracts.SustainabilityAssessmentRequestV1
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
	assessment, err := s.repository.AssessSustainability(r.Context(), s.sustainability, request)
	switch {
	case err == nil:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, assessment)
	case errors.Is(err, contracts.SustainabilityRejectionInvalidRequest), errors.Is(err, ErrDeviceStateInvalid):
		invalid()
	case errors.Is(err, ErrRepositoryNotFound):
		http.Error(w, "device not found", http.StatusNotFound)
	default:
		http.Error(w, "sustainability assessment unavailable", http.StatusServiceUnavailable)
	}
}
