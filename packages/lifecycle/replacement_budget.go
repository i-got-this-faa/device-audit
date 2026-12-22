package lifecycle

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
)

var budgetCurrencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)

// BudgetRange holds inclusive low/high estimates in integer minor units
// (such as paise or cents). An absent *BudgetRange means no usable quote;
// &BudgetRange{} is a quoted zero, not missing data.
type BudgetRange struct {
	Low, High int64
}

// BudgetPart describes one part to repair, upgrade or replace under the
// device's lifecycle recommendation. InstalledCost can include parts,
// labour and tax according to the operator's stated assumptions.
type BudgetPart struct {
	ComponentID   string
	InstalledCost *BudgetRange
}

// BudgetDevice is a server-derived input for one device in the selected
// cohort. Buckets use lifecycle action names; absence means insufficient
// evidence. All entered amounts use Currency. Repair and upgrade require
// a component plan to be priced; missing plans remain unpriced.
type BudgetDevice struct {
	DeviceID        string
	DeviceName      string
	Action          string
	Currency        string
	ReplacementCost *BudgetRange
	// ServiceCost is a saved all-in repair/upgrade estimate, used only
	// when individual parts are not quoted. It is never added to Parts.
	ServiceCost       *BudgetRange
	ComponentCategory string
	Parts             []BudgetPart
	// Reviewed lines are a known subtotal until an operator confirms the entire job is covered.
	PartPlanIncomplete bool
	// Reasons are the stable lifecycle rationale or refusal codes behind
	// Action. They are copied, sorted and deduplicated into the drill-down.
	Reasons []string
}

// BudgetScenario keeps the known subtotal distinct from a complete total.
// UnpricedDeviceIDs includes devices with a partially priced repair.
type BudgetScenario struct {
	KnownSubtotal     BudgetRange
	Total             *BudgetRange
	UnpricedDeviceIDs []string
}

// BudgetDeviceDecision provides the drill-down behind the counts. Part IDs
// are only shown for repair/upgrade so a whole-device replacement does not
// also count its component work.
type BudgetDeviceDecision struct {
	DeviceID          string
	DeviceName        string `json:",omitempty"`
	Action            string
	ComponentIDs      []string
	ComponentCategory string
	PlannedOutlay     *BudgetRange
	Reasons           []string
}

// ReplacementBudget compares gross outlay within a single currency and fleet
// snapshot. It excludes operating expenses and resale/disposal offsets.
// CostAvoided may be negative and is absent unless both scenarios are fully
// priced. Every percentage uses the entire selected fleet (FleetSize) as
// its denominator, including unknowns, so the five buckets sum to 100.
type ReplacementBudget struct {
	Currency                                string
	FleetSize                               int
	Replace, Repair, Upgrade, Keep, Unknown int
	ReplacePercent, RepairPercent           *float64
	UpgradePercent, KeepPercent             *float64
	UnknownPercent                          *float64
	ReplaceAll, EvidenceLed                 BudgetScenario
	CostAvoided                             *BudgetRange
	Devices                                 []BudgetDeviceDecision
}

// EstimateReplacementBudget prices a proposed plan without changing any
// recommendations or interpreting telemetry. The caller is responsible for
// supplying a deduplicated cohort and a single, explicitly selected currency.
func EstimateReplacementBudget(currency string, devices []BudgetDevice) (ReplacementBudget, error) {
	if !budgetCurrencyPattern.MatchString(currency) {
		return ReplacementBudget{}, fmt.Errorf("expected a three-letter currency code")
	}
	out := ReplacementBudget{
		Currency: currency, FleetSize: len(devices),
		Devices: make([]BudgetDeviceDecision, 0, len(devices)),
	}
	seen := make(map[string]bool, len(devices))
	for _, device := range devices {
		if device.DeviceID == "" || seen[device.DeviceID] {
			return ReplacementBudget{}, fmt.Errorf("missing or duplicate budget device ID %q", device.DeviceID)
		}
		seen[device.DeviceID] = true
		if device.Currency != currency {
			return ReplacementBudget{}, fmt.Errorf("device %q currency does not match budget currency", device.DeviceID)
		}

		baseline := device.ReplacementCost
		if err := addBudgetQuote(&out.ReplaceAll.KnownSubtotal, baseline); err != nil {
			return ReplacementBudget{}, fmt.Errorf("replacement baseline for %q: %w", device.DeviceID, err)
		}
		if baseline == nil {
			out.ReplaceAll.UnpricedDeviceIDs = append(out.ReplaceAll.UnpricedDeviceIDs, device.DeviceID)
		}

		row := BudgetDeviceDecision{DeviceID: device.DeviceID, DeviceName: device.DeviceName, Action: device.Action, Reasons: []string{}}
		for _, reason := range device.Reasons {
			if reason != "" && !slices.Contains(row.Reasons, reason) {
				row.Reasons = append(row.Reasons, reason)
			}
		}
		sort.Strings(row.Reasons)
		var known BudgetRange
		var priced bool
		switch device.Action {
		case "replace":
			out.Replace++
			if baseline != nil {
				known, priced = *baseline, true
			}
		case "repair", "upgrade":
			if device.Action == "repair" {
				out.Repair++
			} else {
				out.Upgrade++
			}
			row.ComponentCategory = device.ComponentCategory
			priced = len(device.Parts) > 0 && !device.PartPlanIncomplete
			if len(device.Parts) == 0 && !device.PartPlanIncomplete && device.ServiceCost != nil {
				if err := addBudgetQuote(&known, device.ServiceCost); err != nil {
					return ReplacementBudget{}, fmt.Errorf("saved repair/upgrade cost for %q: %w", device.DeviceID, err)
				}
				priced = true
			}
			partIDs := make(map[string]bool, len(device.Parts))
			for _, part := range device.Parts {
				if part.ComponentID == "" || partIDs[part.ComponentID] {
					return ReplacementBudget{}, fmt.Errorf("missing or duplicate budget component ID on device %q", device.DeviceID)
				}
				partIDs[part.ComponentID] = true
				row.ComponentIDs = append(row.ComponentIDs, part.ComponentID)
				if err := addBudgetQuote(&known, part.InstalledCost); err != nil {
					return ReplacementBudget{}, fmt.Errorf("component %q on %q: %w", part.ComponentID, device.DeviceID, err)
				}
				priced = priced && part.InstalledCost != nil
			}
			sort.Strings(row.ComponentIDs)
		case "retain":
			out.Keep++
			priced = true
		case "", "insufficient_evidence":
			out.Unknown++
			row.Action = "insufficient_evidence"
		default:
			return ReplacementBudget{}, fmt.Errorf("unsupported lifecycle action %q", device.Action)
		}
		if err := addBudgetQuote(&out.EvidenceLed.KnownSubtotal, &known); err != nil {
			return ReplacementBudget{}, fmt.Errorf("evidence-led budget: %w", err)
		}
		if priced {
			row.PlannedOutlay = &known
		} else {
			out.EvidenceLed.UnpricedDeviceIDs = append(out.EvidenceLed.UnpricedDeviceIDs, device.DeviceID)
		}
		out.Devices = append(out.Devices, row)
	}

	sort.Slice(out.Devices, func(i, j int) bool { return out.Devices[i].DeviceID < out.Devices[j].DeviceID })
	finishBudgetScenario(&out.ReplaceAll)
	finishBudgetScenario(&out.EvidenceLed)
	if out.FleetSize > 0 {
		share := func(n int) *float64 { p := float64(n) * 100 / float64(out.FleetSize); return &p }
		out.ReplacePercent, out.RepairPercent, out.UpgradePercent = share(out.Replace), share(out.Repair), share(out.Upgrade)
		out.KeepPercent, out.UnknownPercent = share(out.Keep), share(out.Unknown)
	}
	if all, plan := out.ReplaceAll.Total, out.EvidenceLed.Total; all != nil && plan != nil {
		// A shared replacement quote is the same spend in both scenarios;
		// remove it before subtracting so it cannot widen the savings range.
		var shared BudgetRange
		for _, device := range devices {
			if device.Action == "replace" {
				if err := addBudgetQuote(&shared, device.ReplacementCost); err != nil {
					return ReplacementBudget{}, fmt.Errorf("shared replacement budget: %w", err)
				}
			}
		}
		out.CostAvoided = &BudgetRange{
			Low:  (all.Low - shared.Low) - (plan.High - shared.High),
			High: (all.High - shared.High) - (plan.Low - shared.Low),
		}
	}
	return out, nil
}

func addBudgetQuote(total, quote *BudgetRange) error {
	if quote == nil {
		return nil
	}
	if quote.Low < 0 || quote.High < quote.Low {
		return fmt.Errorf("invalid nonnegative budget range")
	}
	if total.High > math.MaxInt64-quote.High {
		return fmt.Errorf("budget subtotal overflow")
	}
	total.Low += quote.Low
	total.High += quote.High
	return nil
}

func finishBudgetScenario(s *BudgetScenario) {
	if len(s.UnpricedDeviceIDs) == 0 {
		total := s.KnownSubtotal
		s.Total = &total
	}
	sort.Strings(s.UnpricedDeviceIDs)
}
