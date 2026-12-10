package auth

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

const maximumBudgetDevices = 100

var budgetDeviceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type lifecycleBudgetReader interface {
	ReplacementBudgetDevice(context.Context, string) (webconsole.SavedLifecycleInputs, string, error)
}

type replacementBudgetScope struct {
	Currency                   string
	Devices                    []string
	SystemCost                 *lifecycle.BudgetRange
	DisposalMinor, ResaleMinor *int64
}

func parseBudgetScope(q url.Values) (replacementBudgetScope, bool) {
	var scope replacementBudgetScope
	for k, v := range q {
		if (k != "currency" && k != "system_cost_minor" && k != "device" && k != "disposal_minor" && k != "resale_minor") || (k != "device" && len(v) != 1) {
			return scope, false
		}
	}
	scope.Currency = q.Get("currency")
	if !slices.Contains([]string{"INR", "USD", "GBP", "EUR"}, scope.Currency) {
		return scope, false
	}
	if input := q.Get("system_cost_minor"); input != "" {
		n, err := strconv.ParseInt(input, 10, 64)
		if err != nil || n < 0 || n > 1_000_000_000_00 {
			return scope, false
		}
		scope.SystemCost = &lifecycle.BudgetRange{Low: n, High: n}
	}
	for key, dest := range map[string]**int64{"disposal_minor": &scope.DisposalMinor, "resale_minor": &scope.ResaleMinor} {
		if raw := q.Get(key); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 || n > 100_000_000_000 {
				return scope, false
			}
			*dest = &n
		}
	}
	if (scope.DisposalMinor == nil) != (scope.ResaleMinor == nil) {
		return scope, false
	}
	scope.Devices = q["device"]
	if len(scope.Devices) > maximumBudgetDevices {
		return scope, false
	}
	seen := make(map[string]bool, len(scope.Devices))
	for _, id := range scope.Devices {
		if !budgetDeviceID.MatchString(id) || seen[id] {
			return scope, false
		}
		seen[id] = true
	}
	return scope, true
}

func (s *Service) replacementBudget(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid currency, budget or cohort", http.StatusBadRequest)
		return
	}
	scope, ok := parseBudgetScope(query)
	if !ok {
		http.Error(w, "invalid currency, budget or cohort", 400)
		return
	}
	now := s.now().UTC()
	quotes, quoteErr := readBudgetQuotes(w, r, scope.Currency, now)
	if quoteErr != nil {
		http.Error(w, quoteErr.Error(), http.StatusBadRequest)
		return
	}
	reader, ok := s.lifecycle.(lifecycleBudgetReader)
	if !ok || s.devices == nil {
		http.Error(w, "lifecycle planning unavailable", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	active := scope.Devices
	if len(active) == 0 {
		// Do not silently choose an arbitrary prefix of a larger fleet.
		page, err := s.devices.DeviceStates(ctx, "", maximumBudgetDevices)
		if err != nil {
			http.Error(w, "fleet unavailable", 503)
			return
		}
		if page.NextAfter != nil {
			http.Error(w, "select a cohort of at most 100 devices", 422)
			return
		}
		for _, device := range page.Devices {
			if device.RevokedAt == nil && (device.Latest == nil || device.Latest.Source != "fixture") {
				active = append(active, device.DeviceID)
			}
		}
	} else {
		for _, id := range active {
			d, err := s.devices.DeviceState(ctx, id)
			if err != nil && !errors.Is(err, webconsole.ErrDeviceNotFound) {
				http.Error(w, "fleet unavailable", 503)
				return
			}
			if err != nil || d.RevokedAt != nil || (d.Latest != nil && d.Latest.Source == "fixture") {
				http.Error(w, "cohort contains an unavailable device", 422)
				return
			}
		}
	}
	byDevice := make(map[string][]budgetPartQuote)
	for _, quote := range quotes {
		if !slices.Contains(active, quote.DeviceID) {
			http.Error(w, "quote device is not in the active cohort", http.StatusUnprocessableEntity)
			return
		}
		byDevice[quote.DeviceID] = append(byDevice[quote.DeviceID], quote)
	}
	items := make([]lifecycle.BudgetDevice, 0, len(active))
	for _, id := range active {
		saved, action, err := reader.ReplacementBudgetDevice(ctx, id)
		if err != nil {
			http.Error(w, "lifecycle data unavailable", 503)
			return
		}
		item := budgetInput(id, scope, saved, action)
		if !addBudgetQuotes(&item, byDevice[id]) {
			http.Error(w, "quotes require a current repair or upgrade recommendation", http.StatusUnprocessableEntity)
			return
		}
		items = append(items, item)
	}
	budget, err := lifecycle.EstimateReplacementBudget(scope.Currency, items)
	if err != nil {
		http.Error(w, "lifecycle budget unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		GeneratedAt    time.Time                   `json:"generated_at"`
		Plan           lifecycle.ReplacementBudget `json:"plan"`
		ReplaceAllNet  *lifecycle.BudgetRange      `json:"replace_all_net"`
		EvidenceLedNet *lifecycle.BudgetRange      `json:"evidence_led_net"`
		ReviewedQuotes []budgetPartQuote           `json:"reviewed_quotes"`
		SystemCost     *lifecycle.BudgetRange      `json:"system_cost_override"`
		DisposalMinor  *int64                      `json:"disposal_minor_per_replaced_system"`
		ResaleMinor    *int64                      `json:"resale_minor_per_replaced_system"`
	}{now, budget, netBudget(budget.ReplaceAll.Total, budget.FleetSize, scope), netBudget(budget.EvidenceLed.Total, budget.Replace, scope), quotes, scope.SystemCost, scope.DisposalMinor, scope.ResaleMinor})
}

func budgetInput(id string, scope replacementBudgetScope, saved webconsole.SavedLifecycleInputs, action string) lifecycle.BudgetDevice {
	out := lifecycle.BudgetDevice{DeviceID: id, Currency: scope.Currency, Action: action, ReplacementCost: scope.SystemCost}
	if saved.PartCategory != nil {
		out.ComponentCategory = *saved.PartCategory
	}
	if saved.Inputs.Currency != scope.Currency {
		return out
	}
	if out.ReplacementCost == nil {
		out.ReplacementCost = minorBudget(saved.Inputs.ReplacementCostMajor)
	}
	switch action {
	case "repair":
		out.ServiceCost = minorBudget(saved.Inputs.RepairCostMajor)
	case "upgrade":
		out.ServiceCost = minorBudget(saved.Inputs.UpgradeCostMajor)
	}
	return out
}

func minorBudget(major *float64) *lifecycle.BudgetRange {
	if major == nil || math.IsNaN(*major) || math.IsInf(*major, 0) || *major < 0 || *major > 1e9 {
		return nil
	}
	n := int64(math.Round(*major * 100))
	return &lifecycle.BudgetRange{Low: n, High: n}
}

// All inputs are bounded to 100 devices and 1e11 minor units per device.
func netBudget(gross *lifecycle.BudgetRange, count int, scope replacementBudgetScope) *lifecycle.BudgetRange {
	if gross == nil || scope.DisposalMinor == nil || scope.ResaleMinor == nil {
		return nil
	}
	adjustment := int64(count) * (*scope.DisposalMinor - *scope.ResaleMinor)
	return &lifecycle.BudgetRange{Low: gross.Low + adjustment, High: gross.High + adjustment}
}
