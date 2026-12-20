package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

// conditionWearReader reads daily wear gauges for the wear projection.
type conditionWearReader interface {
	ConditionWear(ctx context.Context, deviceIDs []string, from time.Time) (map[string]map[string][]lifecycle.WearPoint, error)
}

// Wear trends are fitted over this many days of daily readings, and a plan
// horizon may be at most this many years ahead.
const (
	conditionWearWindowDays   = 180
	conditionPlanHorizonYears = 5
)

// lifecycleCostReader reads saved lifecycle costs for many devices at once.
type lifecycleCostReader interface {
	SavedLifecycleCosts(ctx context.Context, deviceIDs []string) (map[string]contracts.CostAgeInputsV2, error)
}

// conditionCosts gathers the price evidence for the listed devices' work:
// saved lifecycle costs in currency, and for part replacements short of a
// whole device the stored market price of each part's public part number. It
// never calls a price provider.
func (s *Service) conditionCosts(ctx context.Context, listed []contracts.ConditionRecommendationV1, devices []lifecycle.ConditionDevice,
	currency string, now time.Time) (map[string]lifecycle.ConditionCosts, error) {
	reader, ok := s.lifecycle.(lifecycleCostReader)
	if !ok {
		return nil, errors.New("lifecycle cost store unavailable")
	}
	var ids []string
	for _, r := range listed {
		if r.Action == contracts.ConditionActionReplace || r.Action == contracts.ConditionActionRepair || r.Action == contracts.ConditionActionUpgrade {
			ids = append(ids, r.DeviceID)
		}
	}
	saved, err := reader.SavedLifecycleCosts(ctx, ids)
	if err != nil {
		return nil, err
	}
	inventories := make(map[string]*contracts.InventoryV2, len(devices))
	for _, d := range devices {
		inventories[d.DeviceID] = d.Inventory
	}
	market := pricing.MarketForCurrency(currency)
	out := make(map[string]lifecycle.ConditionCosts, len(ids))
	for _, r := range listed {
		var costs lifecycle.ConditionCosts
		if in, found := saved[r.DeviceID]; found && in.Currency == currency {
			costs.Replacement, costs.Repair, costs.Upgrade = minorBudget(in.ReplacementCostMajor), minorBudget(in.RepairCostMajor), minorBudget(in.UpgradeCostMajor)
		}
		replacesParts := r.Action != contracts.ConditionActionReplace && slices.ContainsFunc(r.Parts, func(p contracts.ConditionPartActionV1) bool {
			return p.Action == contracts.ConditionPartReplace
		})
		if inv := inventories[r.DeviceID]; replacesParts && inv != nil && s.pricing != nil && s.fleetParts != nil {
			stored, _, err := s.fleetParts.PartsForDevice(ctx, market, r.DeviceID)
			if err != nil {
				return nil, err
			}
			costs.Parts = storedPartPrices(*inv, stored, currency, now)
		}
		out[r.DeviceID] = costs
	}
	return out, nil
}

// storedPartPrices maps each inventory component with a public part number to
// its stored bracket. A bracket in another currency, without a range, stale,
// from the future or older than pricing.EstimateAge is not used.
func storedPartPrices(inv contracts.InventoryV2, stored []pricing.FleetPart, currency string, now time.Time) map[string]lifecycle.ConditionPartPrice {
	key := func(maker, part string) string {
		return strings.ToUpper(strings.TrimSpace(maker)) + "\x00" + strings.ToUpper(strings.TrimSpace(part))
	}
	byPart := make(map[string]pricing.FleetPart, len(stored))
	for _, p := range stored {
		byPart[key(p.Manufacturer, p.PartNumber)] = p
	}
	out := make(map[string]lifecycle.ConditionPartPrice, len(inv.Components))
	for _, component := range inv.Components {
		if strings.TrimSpace(component.Manufacturer) == "" || strings.TrimSpace(component.PartNumber) == "" {
			continue
		}
		price := lifecycle.ConditionPartPrice{PartNumber: strings.ToUpper(strings.TrimSpace(component.PartNumber))}
		if p, found := byPart[key(component.Manufacturer, component.PartNumber)]; found && p.Result != nil {
			b := pricing.MakeBracket(*p.Result)
			price.CheckedAt = b.CheckedAt
			price.Outdated = b.Stale || b.CheckedAt.After(now) || now.Sub(b.CheckedAt) >= pricing.EstimateAge
			if b.Currency == currency && b.LowMinor != nil && b.HighMinor != nil {
				price.Range = &lifecycle.BudgetRange{Low: *b.LowMinor, High: *b.HighMinor}
			}
		}
		out[component.ID] = price
	}
	return out
}

// nextFinancialYearEnd is 31 March closing the Indian financial year
// (1 April to 31 March) after the current one.
func nextFinancialYearEnd(now time.Time) time.Time {
	end := now.Year() + 1
	if now.Month() >= time.April {
		end++
	}
	return time.Date(end, time.March, 31, 0, 0, 0, 0, time.UTC)
}

// conditionPlan serves condition-plan.v1 for the unrevoked fleet, optionally
// narrowed to one group and one manufacturer, with wear projected to the
// horizon date (default: the end of the next financial year) and, when an
// administrator gives a currency, priced from stored costs and part prices. It scans at
// most OverviewPageLimit pages, like the overview, and reports a larger fleet
// as partial.
func (s *Service) conditionPlan(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	today := now.Truncate(24 * time.Hour)
	query, err := url.ParseQuery(r.URL.RawQuery)
	valid := err == nil
	for key, values := range query {
		valid = valid && len(values) == 1 && (key == "group_id" || key == "manufacturer" || key == "horizon" || key == "currency") &&
			values[0] != "" && len(values[0]) <= 128
	}
	group, manufacturer := query.Get("group_id"), query.Get("manufacturer")
	horizon := nextFinancialYearEnd(now)
	if raw := query.Get("horizon"); valid && raw != "" {
		horizon, err = time.Parse(time.DateOnly, raw)
		valid = err == nil && !horizon.Before(today) && !horizon.After(today.AddDate(conditionPlanHorizonYears, 0, 0))
	}
	currency := query.Get("currency")
	if !valid || (group != "" && !budgetDeviceID.MatchString(group)) ||
		(currency != "" && !slices.Contains([]string{"INR", "USD", "GBP", "EUR"}, currency)) {
		http.Error(w, "invalid group, manufacturer, horizon or currency", http.StatusBadRequest)
		return
	}
	// A priced plan shows saved lifecycle costs, which, like the Lifecycle
	// view and the replacement budget, are for administrators only.
	if current, ok := sessionFrom(r.Context()); currency != "" && (!ok || current.Role != RoleAdmin) {
		http.Error(w, "pricing the plan requires an administrator", http.StatusForbidden)
		return
	}
	wear, hasWear := s.devices.(conditionWearReader)
	inventories, ok := s.devices.(webconsole.DeviceInventoryReader)
	if !ok {
		http.Error(w, "condition plan unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	var devices []lifecycle.ConditionDevice
	after, partial, unreadableInventories := "", false, 0
	for page := range webconsole.OverviewPageLimit {
		states, err := s.devices.DeviceStates(ctx, after, contracts.DeviceStatePageMaxV1)
		if err != nil {
			s.logger.Error("condition plan device read failed", "error", err)
			http.Error(w, "fleet unavailable", http.StatusServiceUnavailable)
			return
		}
		var ids []string
		for _, state := range states.Devices {
			if state.RevokedAt == nil {
				ids = append(ids, state.DeviceID)
			}
		}
		records := map[string]contracts.InventoryRecordV1{}
		trends := map[string]map[string][]lifecycle.WearPoint{}
		if len(ids) > 0 && hasWear {
			if trends, err = wear.ConditionWear(ctx, ids, today.AddDate(0, 0, -conditionWearWindowDays)); err != nil {
				s.logger.Error("condition plan wear read failed", "error", err)
				http.Error(w, "wear history unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		if len(ids) > 0 {
			records, err = inventories.LatestDeviceInventories(ctx, ids)
			// Unreadable inventories plan without an age, group or vendor, and
			// are counted so the console can say a filter may miss them; any
			// other error fails.
			var unreadable webconsole.InventoryLookupErrors
			if err != nil && !errors.As(err, &unreadable) {
				s.logger.Error("condition plan inventory read failed", "error", err)
				http.Error(w, "inventory unavailable", http.StatusServiceUnavailable)
				return
			}
			unreadableInventories += len(unreadable)
		}
		for _, state := range states.Devices {
			if state.RevokedAt != nil {
				continue
			}
			d := lifecycle.ConditionDevice{DeviceID: state.DeviceID, Latest: state.Latest, Wear: trends[state.DeviceID]}
			if rec, found := records[state.DeviceID]; found {
				d.Inventory = &rec.Inventory
			}
			devices = append(devices, d)
		}
		if states.NextAfter == nil {
			break
		}
		after = *states.NextAfter
		partial = page == webconsole.OverviewPageLimit-1
	}
	plan := lifecycle.ConditionPlan(devices, now, horizon, group, manufacturer)
	plan.Partial, plan.WearHistory, plan.InventoryUnreadable = partial, hasWear, unreadableInventories
	if currency != "" {
		costs, err := s.conditionCosts(ctx, plan.Devices, devices, currency, now)
		if err != nil {
			s.logger.Error("condition plan cost read failed", "error", err)
			http.Error(w, "plan costs unavailable", http.StatusServiceUnavailable)
			return
		}
		lifecycle.PriceConditionPlan(&plan, currency, s.pricing != nil && s.fleetParts != nil, costs)
	}
	if err := plan.Validate(); err != nil {
		s.logger.Error("condition plan failed validation", "error", err)
		http.Error(w, "condition plan unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(plan)
}
