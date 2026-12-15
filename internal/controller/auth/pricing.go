package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

type PartPricing interface {
	Readiness() (string, time.Time)
	Lookup(context.Context, pricing.PublicPart, string, bool) (pricing.SearchResult, error)
}

func (s *Service) partPricesStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	status := struct {
		Enabled     bool   `json:"enabled"`
		Reason      string `json:"reason,omitempty"`
		LastSuccess string `json:"last_success,omitempty"`
	}{Enabled: s.pricing != nil}
	current, _ := sessionFrom(r.Context())
	if s.pricing != nil && current.Role == RoleAdmin {
		reason, last := s.pricing.Readiness()
		status.Reason = reason
		if !last.IsZero() {
			status.LastSuccess = last.Format(time.RFC3339)
		}
	}
	_ = json.NewEncoder(w).Encode(status)
}

func (s *Service) partPrices(w http.ResponseWriter, r *http.Request) {
	if s.pricing == nil {
		http.Error(w, "part pricing disabled", http.StatusServiceUnavailable)
		return
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var input struct {
		Manufacturer        string `json:"manufacturer"`
		PartNumber          string `json:"part_number"`
		Market              string `json:"market"`
		Refresh             bool   `json:"refresh"`
		PublicPartConfirmed bool   `json:"public_part_confirmed"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if ct != "application/json" || r.URL.RawQuery != "" || dec.Decode(&input) != nil ||
		dec.Decode(&struct{}{}) != io.EOF || !input.PublicPartConfirmed {
		http.Error(w, "confirm a public manufacturer and part number", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()
	result, err := s.pricing.Lookup(ctx, pricing.PublicPart{Manufacturer: input.Manufacturer, PartNumber: input.PartNumber}, input.Market, input.Refresh)
	if err != nil {
		switch {
		case errors.Is(err, pricing.ErrInvalidPart), errors.Is(err, pricing.ErrMarket):
			http.Error(w, "invalid public part or market", http.StatusBadRequest)
		case errors.Is(err, pricing.ErrBusy):
			http.Error(w, "part price lookup busy", http.StatusTooManyRequests)
		default:
			http.Error(w, "part price provider unavailable", http.StatusBadGateway)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(pricing.WithBracket(result))
}

// fleetPart is one row of the fleet parts view. Bracket is null until an
// administrator prices the part.
type fleetPart struct {
	Manufacturer string           `json:"manufacturer"`
	PartNumber   string           `json:"part_number"`
	Type         string           `json:"type"`
	Devices      int              `json:"devices"`
	Bracket      *pricing.Bracket `json:"bracket"`
	Outdated     bool             `json:"outdated"`
}

// fleetPartPrices lists the fleet's catalog part numbers with stored market
// estimates. It never calls a price provider.
func (s *Service) fleetPartPrices(w http.ResponseWriter, r *http.Request) {
	market := r.URL.Query().Get("market")
	if s.pricing == nil || s.fleetParts == nil {
		http.Error(w, "part pricing disabled", http.StatusServiceUnavailable)
		return
	}
	query := r.URL.Query()
	device := query.Get("device_id")
	if device != "" && len(query["device_id"]) == 1 {
		query.Del("device_id")
	}
	if len(query) != 1 || len(query["market"]) != 1 || !pricing.ValidMarket(market) {
		http.Error(w, "choose a market", http.StatusBadRequest)
		return
	}
	parts, truncated, err := s.fleetParts.PartsForDevice(r.Context(), market, device)
	if err != nil {
		http.Error(w, "fleet parts unavailable", http.StatusServiceUnavailable)
		return
	}
	now := s.now()
	reply := struct {
		Estimate  *pricing.PartsEstimate `json:"parts_estimate,omitempty"`
		Market    string                 `json:"market"`
		Parts     []fleetPart            `json:"parts"`
		Unpriced  int                    `json:"unpriced"`
		Truncated bool                   `json:"truncated"`
	}{Market: market, Parts: make([]fleetPart, 0, len(parts)), Truncated: truncated}
	if device != "" {
		estimate := pricing.NewPartsEstimate(market)
		estimate.AddDevice(parts, truncated, now)
		reply.Estimate = &estimate
	}
	for _, part := range parts {
		row := fleetPart{Manufacturer: part.Manufacturer, PartNumber: part.PartNumber, Type: part.Type, Devices: part.Devices}
		if part.Result != nil {
			bracket := pricing.MakeBracket(*part.Result)
			row.Bracket = &bracket
			row.Outdated = now.Sub(part.Result.CheckedAt) >= pricing.EstimateAge
		}
		if pricing.NeedsPrice(part, now) {
			reply.Unpriced++
		}
		reply.Parts = append(reply.Parts, row)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

// priceFleetParts is the administrator's explicit opt-in to send the
// fleet's public part numbers (maker, part number and market only) to the
// configured price provider, a bounded batch per request.
func (s *Service) priceFleetParts(w http.ResponseWriter, r *http.Request) {
	if s.pricing == nil || s.fleetParts == nil {
		http.Error(w, "part pricing disabled", http.StatusServiceUnavailable)
		return
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var input struct {
		Market               string `json:"market"`
		PublicPartsConfirmed bool   `json:"public_parts_confirmed"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
	dec.DisallowUnknownFields()
	if ct != "application/json" || r.URL.RawQuery != "" || dec.Decode(&input) != nil ||
		dec.Decode(&struct{}{}) != io.EOF || !input.PublicPartsConfirmed || !pricing.ValidMarket(input.Market) {
		http.Error(w, "confirm sending public part numbers and choose a market", http.StatusBadRequest)
		return
	}
	parts, _, err := s.fleetParts.FleetParts(r.Context(), input.Market)
	if err != nil {
		http.Error(w, "fleet parts unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	priced, remaining, err := pricing.PriceFleetParts(ctx, s.pricing, parts, input.Market, s.now())
	switch {
	case errors.Is(err, pricing.ErrMarket):
		http.Error(w, "the configured price provider does not cover this market", http.StatusBadRequest)
		return
	case err != nil && priced == 0:
		http.Error(w, "part price provider unavailable", http.StatusBadGateway)
		return
	}
	// A partial batch still reports the parts that remain.
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Priced    int `json:"priced"`
		Remaining int `json:"remaining"`
	}{priced, remaining})
}
