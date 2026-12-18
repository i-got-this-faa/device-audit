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

// conditionPlan serves condition-plan.v1 for the unrevoked fleet, optionally
// narrowed to one group and one manufacturer. It scans at most
// OverviewPageLimit pages, like the overview, and reports a larger fleet as
// partial.
func (s *Service) conditionPlan(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	valid := err == nil
	for key, values := range query {
		valid = valid && len(values) == 1 && (key == "group_id" || key == "manufacturer") &&
			values[0] != "" && len(values[0]) <= 128
	}
	group, manufacturer := query.Get("group_id"), query.Get("manufacturer")
	if !valid || (group != "" && !budgetDeviceID.MatchString(group)) {
		http.Error(w, "invalid group or manufacturer filter", http.StatusBadRequest)
		return
	}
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
			d := lifecycle.ConditionDevice{DeviceID: state.DeviceID, Latest: state.Latest}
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
	plan := lifecycle.ConditionPlan(devices, s.now(), group, manufacturer)
	plan.Partial = partial
	if err := plan.Validate(); err != nil {
		s.logger.Error("condition plan failed validation", "error", err)
		http.Error(w, "condition plan unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(plan)
}
