package lifecycle

import (
	"cmp"
	"slices"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

// ConditionCosts is one device's price evidence in the plan currency. The
// saved costs are nil unless the device's lifecycle inputs were saved in
// that currency. Parts maps an inventory component ID to its stored price.
type ConditionCosts struct {
	Replacement, Repair, Upgrade *BudgetRange
	Parts                        map[string]ConditionPartPrice
}

// ConditionPartPrice is the stored market bracket for one component's public
// part number. Range is nil when no usable price is stored; Outdated marks a
// price that exists but must be refreshed in Part prices first.
type ConditionPartPrice struct {
	Manual     bool
	PartNumber string
	Range      *BudgetRange
	Outdated   bool
	CheckedAt  time.Time
}

// PriceConditionPlan prices each listed device's recommended work and totals
// it by priority, group, manufacturer and kind. A whole replacement uses the
// saved replacement cost and a cooling repair the saved repair cost. Part
// replacements use stored part prices when every part has one; otherwise the
// saved upgrade cost stands in for the whole upgrade, and without one the
// priced parts are a known subtotal. partPrices is false when Part prices
// are off. It never looks up a price.
func PriceConditionPlan(plan *c.ConditionPlanV1, currency string, partPrices bool, costs map[string]ConditionCosts) {
	budget := c.ConditionBudgetV1{Currency: currency, PartPrices: partPrices, Total: c.ConditionBudgetTotalV1{Key: "all"},
		ByPriority: []c.ConditionBudgetTotalV1{}, ByGroup: []c.ConditionBudgetTotalV1{},
		ByManufacturer: []c.ConditionBudgetTotalV1{}, ByKind: []c.ConditionBudgetTotalV1{}}
	for i := range plan.Devices {
		d := &plan.Devices[i]
		lines := conditionCostLines(*d, costs[d.DeviceID], partPrices, &budget.OldestPriceCheck)
		cost := c.ConditionCostV1{Complete: true, Lines: lines}
		for _, l := range lines {
			if l.LowMinor == nil {
				cost.Complete = false
				continue
			}
			cost.LowMinor += *l.LowMinor
			cost.HighMinor += *l.HighMinor
		}
		d.Cost = &cost
		if d.Action == c.ConditionActionInsufficient {
			budget.Unassessed++
		}
		if len(lines) == 0 {
			continue
		}
		addBudgetTotal(&budget.Total, lines)
		addBudgetSlice(&budget.ByPriority, d.Priority, lines)
		addBudgetSlice(&budget.ByGroup, d.GroupID, lines)
		addBudgetSlice(&budget.ByManufacturer, d.Manufacturer, lines)
		byKind := map[string][]c.ConditionCostLineV1{}
		for _, l := range lines {
			byKind[l.Kind] = append(byKind[l.Kind], l)
		}
		for kind, kindLines := range byKind {
			addBudgetSlice(&budget.ByKind, kind, kindLines)
		}
	}
	rank := map[string]int{c.ConditionPriorityUrgent: 0, c.ConditionPriorityPlanned: 1, c.ConditionPriorityWatch: 2, c.ConditionPriorityNone: 3}
	slices.SortFunc(budget.ByPriority, func(a, b c.ConditionBudgetTotalV1) int { return cmp.Compare(rank[a.Key], rank[b.Key]) })
	for _, totals := range [][]c.ConditionBudgetTotalV1{budget.ByGroup, budget.ByManufacturer, budget.ByKind} {
		slices.SortFunc(totals, func(a, b c.ConditionBudgetTotalV1) int {
			return cmp.Or(cmp.Compare(b.HighMinor, a.HighMinor), cmp.Compare(a.Key, b.Key))
		})
	}
	plan.Budget = &budget
}

func conditionCostLines(r c.ConditionRecommendationV1, costs ConditionCosts, partPrices bool, oldest **time.Time) []c.ConditionCostLineV1 {
	saved := func(componentID, kind, source string, amount *BudgetRange) c.ConditionCostLineV1 {
		l := c.ConditionCostLineV1{ComponentID: componentID, Kind: kind}
		if amount == nil {
			l.Unpriced = c.ConditionUnpricedNoSavedCost
			return l
		}
		l.Source, l.LowMinor, l.HighMinor = source, &amount.Low, &amount.High
		return l
	}
	// A whole replacement covers every part. Otherwise each planned part
	// replacement and the cooling repair are priced, so no work drops out.
	if r.Action == c.ConditionActionReplace {
		return []c.ConditionCostLineV1{saved("", "device", c.ConditionCostSavedReplacement, costs.Replacement)}
	}
	lines := []c.ConditionCostLineV1{}
	var checks []time.Time
	complete, repair := true, false
	for _, p := range r.Parts {
		repair = repair || p.Action == c.ConditionPartRepair
		if p.Action != c.ConditionPartReplace || slices.ContainsFunc(lines, func(l c.ConditionCostLineV1) bool { return l.ComponentID == p.ComponentID }) {
			continue
		}
		l := c.ConditionCostLineV1{ComponentID: p.ComponentID, Kind: p.Kind}
		price, found := costs.Parts[p.ComponentID]
		l.PartNumber = price.PartNumber
		switch {
		case !partPrices:
			l.Unpriced = c.ConditionUnpricedPricesOff
		case !found || price.PartNumber == "" && !price.Manual:
			l.Unpriced = c.ConditionUnpricedNoPartNumber
		case price.Outdated:
			l.Unpriced = c.ConditionUnpricedOutdatedPrice
		case price.Range == nil:
			l.Unpriced = c.ConditionUnpricedNoPartPrice
		default:
			l.Source, l.LowMinor, l.HighMinor = c.ConditionCostStoredPartPrice, &price.Range.Low, &price.Range.High
			if price.Manual {
				l.Source = c.ConditionCostManualPartPrice
				l.ManualSetAt = &price.CheckedAt
			}
			checks = append(checks, price.CheckedAt)
		}
		complete = complete && l.Unpriced == ""
		lines = append(lines, l)
	}
	if !complete && costs.Upgrade != nil {
		lines, checks = []c.ConditionCostLineV1{saved("", "upgrade", c.ConditionCostSavedUpgrade, costs.Upgrade)}, nil
	}
	if repair {
		lines = append(lines, saved("cpu", "cpu", c.ConditionCostSavedRepair, costs.Repair))
	}
	for _, t := range checks {
		if *oldest == nil || t.Before(**oldest) {
			checked := t.UTC()
			*oldest = &checked
		}
	}
	return lines
}

func addBudgetSlice(totals *[]c.ConditionBudgetTotalV1, key string, lines []c.ConditionCostLineV1) {
	i := slices.IndexFunc(*totals, func(t c.ConditionBudgetTotalV1) bool { return t.Key == key })
	if i < 0 {
		*totals = append(*totals, c.ConditionBudgetTotalV1{Key: key})
		i = len(*totals) - 1
	}
	addBudgetTotal(&(*totals)[i], lines)
}

// addBudgetTotal adds one device's lines. Amounts are bounded by the inputs:
// at most 2,000 devices, each line at most 1e11 minor units.
func addBudgetTotal(t *c.ConditionBudgetTotalV1, lines []c.ConditionCostLineV1) {
	t.Devices++
	for _, l := range lines {
		if l.LowMinor == nil {
			t.UnpricedLines++
			continue
		}
		t.LowMinor += *l.LowMinor
		t.HighMinor += *l.HighMinor
	}
}
