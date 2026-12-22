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
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

const maximumBudgetDevices = 100

var budgetDeviceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type lifecycleBudgetReader interface {
	ReplacementBudgetDevice(context.Context, string) (webconsole.SavedLifecycleInputs, string, []string, error)
}

type replacementBudgetScope struct {
	Currency                   string
	Devices                    []string
	SystemCost                 *lifecycle.BudgetRange
	CycleDate                  time.Time
	DisposalMinor, ResaleMinor *int64
}

var budgetQueryKeys = []string{"currency", "system_cost_minor", "system_cost_high_minor", "device", "disposal_minor", "resale_minor", "cycle_date"}

// A planned cycle may be at most this far ahead. Recommendations and quotes
// are still evaluated at the calculation time; the cycle date only flags
// quotes that lapse before the planned purchase.
const maximumBudgetCycleYears = 3

func parseBudgetScope(q url.Values, now time.Time) (replacementBudgetScope, bool) {
	var scope replacementBudgetScope
	for k, v := range q {
		if !slices.Contains(budgetQueryKeys, k) || (k != "device" && len(v) != 1) {
			return scope, false
		}
	}
	scope.Currency = q.Get("currency")
	if !slices.Contains([]string{"INR", "USD", "GBP", "EUR"}, scope.Currency) {
		return scope, false
	}
	today := now.UTC().Truncate(24 * time.Hour)
	scope.CycleDate = today
	if raw := q.Get("cycle_date"); raw != "" {
		d, err := time.Parse(time.DateOnly, raw)
		if err != nil || d.Before(today) || d.After(today.AddDate(maximumBudgetCycleYears, 0, 0)) {
			return scope, false
		}
		scope.CycleDate = d
	}
	if input := q.Get("system_cost_minor"); input != "" {
		n, err := strconv.ParseInt(input, 10, 64)
		if err != nil || n < 0 || n > 1_000_000_000_00 {
			return scope, false
		}
		scope.SystemCost = &lifecycle.BudgetRange{Low: n, High: n}
	}
	if input := q.Get("system_cost_high_minor"); input != "" {
		n, err := strconv.ParseInt(input, 10, 64)
		if err != nil || scope.SystemCost == nil || n < scope.SystemCost.Low || n > 1_000_000_000_00 {
			return scope, false
		}
		scope.SystemCost.High = n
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
	now := s.now().UTC()
	scope, ok := parseBudgetScope(query, now)
	if !ok {
		http.Error(w, "invalid currency, budget, cycle date or cohort", 400)
		return
	}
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
	deviceNames := make(map[string]string)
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
				if device.Name != "" {
					deviceNames[device.DeviceID] = device.Name
				}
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
			if d.Name != "" {
				deviceNames[d.DeviceID] = d.Name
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
		saved, action, reasons, err := reader.ReplacementBudgetDevice(ctx, id)
		if err != nil {
			http.Error(w, "lifecycle data unavailable", 503)
			return
		}
		item := budgetInput(id, deviceNames[id], scope, saved, action)
		item.Reasons = reasons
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
	// Retail listings cannot establish a complete installed job or system price.
	market := pricing.MarketForCurrency(scope.Currency)
	estimate := pricing.NewPartsEstimate(market)
	if s.fleetParts == nil {
		estimate.Missing("Enable part prices and configure DEVICE_AUDIT_PART_PRICES_API_KEY.")
	} else if len(active) == 0 {
		estimate.Missing("Select active devices with inventory.")
	} else {
		for _, id := range active {
			parts, truncated, err := s.fleetParts.PartsForDevice(ctx, market, id)
			if err != nil {
				estimate.Missing("Retry loading stored part prices.")
				continue
			}
			estimate.AddDevice(parts, truncated, now)
		}
	}
	var lapsing []budgetQuoteRef
	for _, q := range quotes {
		if expires, _ := time.Parse(time.DateOnly, q.ValidThrough); expires.Before(scope.CycleDate) {
			lapsing = append(lapsing, budgetQuoteRef{q.DeviceID, q.ComponentID, q.ValidThrough})
		}
	}
	slices.SortFunc(lapsing, func(a, b budgetQuoteRef) int {
		if a.DeviceID != b.DeviceID {
			return strings.Compare(a.DeviceID, b.DeviceID)
		}
		return strings.Compare(a.ComponentID, b.ComponentID)
	})
	w.Header().Set("Content-Type", "application/json")
	var replyNames map[string]string
	if len(deviceNames) > 0 {
		replyNames = deviceNames
	}
	_ = json.NewEncoder(w).Encode(struct {
		PartsEstimate  pricing.PartsEstimate       `json:"parts_estimate"`
		GeneratedAt    time.Time                   `json:"generated_at"`
		CycleDate      string                      `json:"cycle_date"`
		DeviceNames    map[string]string           `json:"device_names,omitempty"`
		Plan           lifecycle.ReplacementBudget `json:"plan"`
		ReplaceAllNet  *lifecycle.BudgetRange      `json:"replace_all_net"`
		EvidenceLedNet *lifecycle.BudgetRange      `json:"evidence_led_net"`
		ReviewedQuotes []budgetPartQuote           `json:"reviewed_quotes"`
		Lapsing        []budgetQuoteRef            `json:"quotes_expiring_before_cycle"`
		SystemCost     *lifecycle.BudgetRange      `json:"system_cost_override"`
		DisposalMinor  *int64                      `json:"disposal_minor_per_replaced_system"`
		ResaleMinor    *int64                      `json:"resale_minor_per_replaced_system"`
	}{estimate, now, scope.CycleDate.Format(time.DateOnly), replyNames, budget, netBudget(budget.ReplaceAll.Total, budget.FleetSize, scope), netBudget(budget.EvidenceLed.Total, budget.Replace, scope), quotes, nonNilQuoteRefs(lapsing), scope.SystemCost, scope.DisposalMinor, scope.ResaleMinor})
}

// budgetQuoteRef names a reviewed quote that is valid today but lapses
// before the planned cycle date, so it must be renewed before purchase.
type budgetQuoteRef struct {
	DeviceID     string `json:"device_id"`
	ComponentID  string `json:"component_id"`
	ValidThrough string `json:"valid_through"`
}

func nonNilQuoteRefs(refs []budgetQuoteRef) []budgetQuoteRef {
	if refs == nil {
		return []budgetQuoteRef{}
	}
	return refs
}

func budgetInput(id, name string, scope replacementBudgetScope, saved webconsole.SavedLifecycleInputs, action string) lifecycle.BudgetDevice {
	out := lifecycle.BudgetDevice{DeviceID: id, DeviceName: name, Currency: scope.Currency, Action: action, ReplacementCost: scope.SystemCost}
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
