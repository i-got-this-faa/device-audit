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
	Lookup(context.Context, pricing.PublicPart, string, bool) (pricing.SearchResult, error)
}

func (s *Service) partPricesStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Enabled bool `json:"enabled"`
	}{s.pricing != nil})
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
	_ = json.NewEncoder(w).Encode(result)
}
