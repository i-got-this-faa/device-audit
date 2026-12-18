package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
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
// horizon date (default: the end of the next financial year). It scans at
// most OverviewPageLimit pages, like the overview, and reports a larger fleet
// as partial.
func (s *Service) conditionPlan(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	today := now.Truncate(24 * time.Hour)
	query, err := url.ParseQuery(r.URL.RawQuery)
	valid := err == nil
	for key, values := range query {
		valid = valid && len(values) == 1 && (key == "group_id" || key == "manufacturer" || key == "horizon") &&
			values[0] != "" && len(values[0]) <= 128
	}
	group, manufacturer := query.Get("group_id"), query.Get("manufacturer")
	horizon := nextFinancialYearEnd(now)
	if raw := query.Get("horizon"); valid && raw != "" {
		horizon, err = time.Parse(time.DateOnly, raw)
		valid = err == nil && !horizon.Before(today) && !horizon.After(today.AddDate(conditionPlanHorizonYears, 0, 0))
	}
	if !valid || (group != "" && !budgetDeviceID.MatchString(group)) {
		http.Error(w, "invalid group, manufacturer or horizon", http.StatusBadRequest)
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
	after, partial := "", false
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
			// Unreadable inventories plan without an age; any other error fails.
			var unreadable webconsole.InventoryLookupErrors
			if err != nil && !errors.As(err, &unreadable) {
				s.logger.Error("condition plan inventory read failed", "error", err)
				http.Error(w, "inventory unavailable", http.StatusServiceUnavailable)
				return
			}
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
	plan.Partial, plan.WearHistory = partial, hasWear
	if err := plan.Validate(); err != nil {
		s.logger.Error("condition plan failed validation", "error", err)
		http.Error(w, "condition plan unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(plan)
}
