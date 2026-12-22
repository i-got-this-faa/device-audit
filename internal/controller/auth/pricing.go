package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

type PartPricing interface {
	Readiness() (string, time.Time)
	SupportedMarkets() []string
	Lookup(context.Context, pricing.PublicPart, string, bool) (pricing.SearchResult, error)
}

type partPriceError struct {
	Reason           string   `json:"reason"`
	SupportedMarkets []string `json:"supported_markets,omitempty"`
}

func writePartPriceError(w http.ResponseWriter, status int, reason string, supportedMarkets []string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(partPriceError{
		Reason:           reason,
		SupportedMarkets: supportedMarkets,
	})
}

func (s *Service) partPricesStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	status := struct {
		Enabled          bool                    `json:"enabled"`
		SupportedMarkets []string                `json:"supported_markets,omitempty"`
		Reason           string                  `json:"reason,omitempty"`
		LastSuccess      string                  `json:"last_success,omitempty"`
		Schedule         *pricing.ScheduleStatus `json:"schedule,omitempty"`
	}{Enabled: s.pricing != nil}
	if s.pricing != nil {
		status.SupportedMarkets = s.pricing.SupportedMarkets()
	}
	current, _ := sessionFrom(r.Context())
	if current.Role == RoleAdmin {
		schedule := s.priceSchedule.Status(r.Context())
		status.Schedule = &schedule
	}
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
		writePartPriceError(w, http.StatusServiceUnavailable, pricing.ErrorDisabled, nil)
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
		writePartPriceError(w, http.StatusBadRequest, pricing.ErrorInvalidPart, nil)
		return
	}
	part := pricing.PublicPart{Manufacturer: input.Manufacturer, PartNumber: input.PartNumber}
	if !pricing.Searchable(part) {
		writePartPriceError(w, http.StatusBadRequest, pricing.ErrorInvalidPart, nil)
		return
	}
	supported := s.pricing.SupportedMarkets()
	if !pricing.ValidMarket(input.Market) || (len(supported) > 0 && !slices.Contains(supported, input.Market)) {
		writePartPriceError(w, http.StatusBadRequest, pricing.ErrorUnsupportedMarket, supported)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()
	result, err := s.pricing.Lookup(ctx, part, input.Market, input.Refresh)
	if err != nil {
		switch {
		case errors.Is(err, pricing.ErrInvalidPart):
			writePartPriceError(w, http.StatusBadRequest, pricing.ErrorInvalidPart, nil)
		case errors.Is(err, pricing.ErrMarket):
			writePartPriceError(w, http.StatusBadRequest, pricing.ErrorUnsupportedMarket, supported)
		case errors.Is(err, pricing.ErrBusy):
			writePartPriceError(w, http.StatusTooManyRequests, pricing.ErrorBusy, nil)
		default:
			current, _ := sessionFrom(r.Context())
			reason := pricing.ErrorUnavailable
			if current.Role == RoleAdmin {
				reason = pricing.ReadinessReason(err)
			}
			writePartPriceError(w, http.StatusBadGateway, reason, nil)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(pricing.WithBracket(result))
}

// fleetPart is one row of the fleet parts view. Bracket is null until an
// administrator prices the part.
type fleetPart struct {
	Model        string           `json:"model,omitempty"`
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
	if s.fleetParts == nil {
		writePartPriceError(w, http.StatusServiceUnavailable, pricing.ErrorDisabled, nil)
		return
	}
	query := r.URL.Query()
	market := query.Get("market")
	device := query.Get("device_id")
	if device != "" && len(query["device_id"]) == 1 {
		query.Del("device_id")
	}
	var supported []string
	if s.pricing != nil {
		supported = s.pricing.SupportedMarkets()
	}
	if len(query) != 1 || len(query["market"]) != 1 || (device != "" && !assistantDeviceID.MatchString(device)) {
		writePartPriceError(w, http.StatusBadRequest, pricing.ErrorInvalidPart, nil)
		return
	}
	if !pricing.ValidMarket(market) {
		writePartPriceError(w, http.StatusBadRequest, pricing.ErrorUnsupportedMarket, supported)
		return
	}
	parts, truncated, err := s.fleetParts.PartsForDevice(r.Context(), market, device)
	if err != nil {
		writePartPriceError(w, http.StatusServiceUnavailable, pricing.ErrorUnavailable, nil)
		return
	}
	now := s.now()
	reply := struct {
		Estimate         *pricing.PartsEstimate `json:"parts_estimate,omitempty"`
		DeviceName       string                 `json:"device_name,omitempty"`
		Market           string                 `json:"market"`
		SupportedMarkets []string               `json:"supported_markets,omitempty"`
		Parts            []fleetPart            `json:"parts"`
		Unpriced         int                    `json:"unpriced"`
		Truncated        bool                   `json:"truncated"`
	}{Market: market, SupportedMarkets: supported, Parts: make([]fleetPart, 0, len(parts)), Truncated: truncated}
	if device != "" {
		reply.DeviceName = s.deviceName(r, device)
		estimate := pricing.NewPartsEstimate(market)
		estimate.AddDevice(parts, truncated, now)
		reply.Estimate = &estimate
	}
	for _, part := range parts {
		row := fleetPart{Model: part.Model, Manufacturer: part.Manufacturer, PartNumber: part.PartNumber, Type: part.Type, Devices: part.Devices}
		row.Bracket = part.Estimate(market, now)
		row.Outdated = row.Bracket != nil && row.Bracket.Stale
		if s.pricing != nil && pricing.NeedsPrice(part, now) {
			reply.Unpriced++
		}
		reply.Parts = append(reply.Parts, row)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

// priceFleetParts is the administrator's explicit opt-in to send public part
// numbers (maker, part number and market only) for the fleet or one device to
// the configured price provider, a bounded batch per request.
func (s *Service) priceFleetParts(w http.ResponseWriter, r *http.Request) {
	if s.pricing == nil || s.fleetParts == nil {
		writePartPriceError(w, http.StatusServiceUnavailable, pricing.ErrorDisabled, nil)
		return
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var input struct {
		Market               string `json:"market"`
		DeviceID             string `json:"device_id,omitempty"`
		PublicPartsConfirmed bool   `json:"public_parts_confirmed"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if ct != "application/json" || r.URL.RawQuery != "" || dec.Decode(&input) != nil ||
		dec.Decode(&struct{}{}) != io.EOF || !input.PublicPartsConfirmed ||
		(input.DeviceID != "" && !assistantDeviceID.MatchString(input.DeviceID)) {
		writePartPriceError(w, http.StatusBadRequest, pricing.ErrorInvalidPart, nil)
		return
	}
	supported := s.pricing.SupportedMarkets()
	if !pricing.ValidMarket(input.Market) || (len(supported) > 0 && !slices.Contains(supported, input.Market)) {
		writePartPriceError(w, http.StatusBadRequest, pricing.ErrorUnsupportedMarket, supported)
		return
	}
	parts, _, err := s.fleetParts.PartsForDevice(r.Context(), input.Market, input.DeviceID)
	if err != nil {
		writePartPriceError(w, http.StatusServiceUnavailable, pricing.ErrorUnavailable, nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	priced, remaining, err := pricing.PriceFleetParts(ctx, s.pricing, parts, input.Market, s.now())
	switch {
	case errors.Is(err, pricing.ErrMarket):
		writePartPriceError(w, http.StatusBadRequest, pricing.ErrorUnsupportedMarket, supported)
		return
	case errors.Is(err, pricing.ErrBusy) && priced == 0:
		writePartPriceError(w, http.StatusTooManyRequests, pricing.ErrorBusy, nil)
		return
	case err != nil && priced == 0:
		current, _ := sessionFrom(r.Context())
		reason := pricing.ErrorUnavailable
		if current.Role == RoleAdmin {
			reason = pricing.ReadinessReason(err)
		}
		writePartPriceError(w, http.StatusBadGateway, reason, nil)
		return
	}
	// A partial batch still reports the parts that remain.
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Priced    int `json:"priced"`
		Remaining int `json:"remaining"`
	}{priced, remaining})
}
