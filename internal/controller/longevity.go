package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

// EstimateLongevity applies device-longevity.v1 (LIF03 #122) to one enrolled
// device. It reads the device's stored prediction history in the window,
// through the same integrity checks as the history API, and counts its
// diagnostic assignments that reached a terminal state in the window.
// Nothing is written.
func (s *PostgresRepository) EstimateLongevity(ctx context.Context, request contracts.LongevityEstimateRequestV1) (contracts.LongevityEstimateV1, error) {
	if err := request.Validate(); err != nil {
		return contracts.LongevityEstimateV1{}, err
	}
	from, to := request.WindowStart.UTC().Truncate(time.Microsecond), request.WindowEnd.UTC().Truncate(time.Microsecond)
	if !from.Before(to) {
		return contracts.LongevityEstimateV1{}, contracts.LongevityRejectionInvalidRequest
	}
	// Stored times have microsecond precision; the echoed window does too.
	in := lifecycle.LongevityInput{Request: request}
	in.Request.WindowStart, in.Request.WindowEnd = from, to
	// Prediction history serves at most 31 days per query, so the window is
	// read in consecutive chunks. Records are append-only, so chunks read in
	// separate snapshots cannot contradict each other.
	for start := from; start.Before(to) && !in.Truncated; {
		end := start.Add(contracts.PredictionHistoryWindowMaxV1)
		if end.After(to) {
			end = to
		}
		var after *predictionHistoryCursor
		for {
			page, err := s.PredictionHistory(ctx, request.DeviceID, start, end, after, contracts.PredictionHistoryPageMaxV1)
			if err != nil {
				return contracts.LongevityEstimateV1{}, err
			}
			in.Records = append(in.Records, page.Records...)
			if len(in.Records) > contracts.LongevityMaxRecordsV1 {
				in.Records, in.Truncated = nil, true
				break
			}
			if page.NextAfter == nil {
				break
			}
			cursor, err := parsePredictionHistoryCursor(*page.NextAfter)
			if err != nil {
				return contracts.LongevityEstimateV1{}, err
			}
			after = &cursor
		}
		start = end
	}
	rows, err := s.db.QueryContext(ctx, `SELECT status = 'succeeded', count(*) FROM diagnostic_assignments
		WHERE deployment_id=$1 AND device_id=$2 AND terminal_at >= $3 AND terminal_at < $4
		GROUP BY status = 'succeeded'`, s.deploymentID, request.DeviceID, from, to)
	if err != nil {
		return contracts.LongevityEstimateV1{}, repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var succeeded bool
		var count int
		if err := rows.Scan(&succeeded, &count); err != nil {
			return contracts.LongevityEstimateV1{}, repositoryUnavailable(err)
		}
		if succeeded {
			in.Diagnostics.Succeeded = count
		} else {
			in.Diagnostics.Other = count
		}
	}
	if err := rows.Err(); err != nil {
		return contracts.LongevityEstimateV1{}, repositoryUnavailable(err)
	}
	in.Now = s.now().UTC()
	return lifecycle.EstimateLongevity(in)
}

// estimateLongevity serves POST /console/api/devices/{id}/longevity-estimates.
func (s *DeviceStateService) estimateLongevity(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	invalid := func() {
		http.Error(w, string(contracts.LongevityRejectionInvalidRequest), http.StatusBadRequest)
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
	var request contracts.LongevityEstimateRequestV1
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
	estimate, err := s.repository.EstimateLongevity(r.Context(), request)
	switch {
	case err == nil:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, estimate)
	case errors.Is(err, contracts.LongevityRejectionInvalidRequest), errors.Is(err, ErrDeviceStateInvalid):
		invalid()
	case errors.Is(err, ErrRepositoryNotFound):
		http.Error(w, "device not found", http.StatusNotFound)
	case errors.Is(err, ErrPredictionEvidenceBroken):
		http.Error(w, "prediction evidence failed integrity check", http.StatusInternalServerError)
	default:
		http.Error(w, "longevity estimate unavailable", http.StatusServiceUnavailable)
	}
}
