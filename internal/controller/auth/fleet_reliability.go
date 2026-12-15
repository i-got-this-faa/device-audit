package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	// A request carries only a window, a grouping, filters and gates.
	maxFleetReliabilityRequestBytes = 4 << 10
	// Monthly trends and breakdowns grow with cohorts. A report larger than
	// this needs narrower filters or a shorter window.
	maxFleetReliabilityResponseBytes = 8 << 20
)

// fleetReliability answers one strict device-audit.fleet-reliability-request.v1
// for the configured deployment. Drill-down into one cohort is the same
// request with filters narrowed to that cohort; each cohort carries its
// monthly trends, failure modes and breakdown.
func (s *Service) fleetReliability(w http.ResponseWriter, r *http.Request) {
	if s.insights == nil {
		http.Error(w, "fleet reliability disabled", http.StatusServiceUnavailable)
		return
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" || r.URL.RawQuery != "" {
		http.Error(w, "expected a JSON fleet reliability request", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFleetReliabilityRequestBytes))
	var request contracts.FleetReliabilityRequestV1
	if err != nil || json.Unmarshal(body, &request) != nil || request.Validate() != nil {
		http.Error(w, "invalid fleet reliability request", http.StatusBadRequest)
		return
	}
	report, err := s.insights.FleetReliability(r.Context(), request)
	switch {
	case errors.Is(err, webconsole.ErrInsightsPending):
		http.Error(w, "fleet reliability history is still being rolled up for this window", http.StatusConflict)
		return
	case errors.Is(err, webconsole.ErrInsightsTooLarge):
		http.Error(w, "fleet reliability window is too large; narrow the filters or the window", http.StatusUnprocessableEntity)
		return
	case err != nil:
		s.logger.Error("console fleet reliability read failed", "error", err)
		http.Error(w, "fleet reliability unavailable", http.StatusServiceUnavailable)
		return
	}
	var encoded bytes.Buffer
	if err := json.NewEncoder(&encoded).Encode(report); err != nil {
		s.logger.Error("console fleet reliability encode failed", "error", err)
		http.Error(w, "fleet reliability unavailable", http.StatusServiceUnavailable)
		return
	}
	if encoded.Len() > maxFleetReliabilityResponseBytes {
		http.Error(w, "fleet reliability report is too large; narrow the filters or the window", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(encoded.Bytes())
}
