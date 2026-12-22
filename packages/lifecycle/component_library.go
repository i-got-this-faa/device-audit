package lifecycle

import (
	"cmp"
	"fmt"
	"slices"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

type LibraryInventory struct {
	ID, Name  string
	Inventory c.InventoryV2
}

type libraryCohort struct {
	members           map[string]c.ComponentDevice
	current, previous reliabilityTally
}

// ComponentLibrary restricts each window to active devices still carrying the
// same catalog key. The daily attachment uses the inventory effective then.
func ComponentLibrary(deployment string, req c.FleetReliabilityRequestV1, inventory []LibraryInventory, days []ReliabilityDay) ([]c.ComponentEntry, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	groups := make(map[c.ComponentKey]*libraryCohort)
	for _, d := range inventory {
		if err := d.Inventory.Validate(); err != nil {
			return nil, err
		}
		member := c.ComponentDevice{ID: d.ID, Name: d.Name, Manufacturer: c.ComponentMaker(d.Inventory.Manufacturer), Model: d.Inventory.Model}
		for _, part := range d.Inventory.Components {
			key, ok := c.LibraryKey(part)
			if !ok {
				continue
			}
			group := reliabilityMapEntry(groups, key)
			if group.members == nil {
				group.members = make(map[string]c.ComponentDevice)
			}
			group.members[d.ID] = member
		}
	}
	seen := make(map[reliabilityDayKey]bool)
	for _, day := range days {
		if err := day.validate(deployment); err != nil {
			return nil, err
		}
		if day.Inventory == nil || len(day.ComponentEvidence) == 0 {
			continue
		}
		dk := reliabilityDayKey{device: day.DeviceID, day: day.Day.Unix()}
		if seen[dk] {
			return nil, fmt.Errorf("duplicate reliability day")
		}
		seen[dk] = true
		combined := make(map[c.ComponentKey]*reliabilityEvidence)
		for _, part := range day.Inventory.Components {
			if evidence := day.ComponentEvidence[part.ID]; len(evidence) > 0 {
				if key, ok := c.LibraryKey(part); ok && groups[key] != nil {
					reliabilityMapEntry(combined, key).merge(evidence)
				}
			}
		}
		for key, evidence := range combined {
			group := groups[key]
			if _, ok := group.members[day.DeviceID]; !ok {
				continue
			}
			if req.Contains(day.Day) {
				evidence.addAny(&group.current, day.DeviceID)
			} else if req.BaselineWindow != nil && req.BaselineWindow.Contains(day.Day) {
				evidence.addAny(&group.previous, day.DeviceID)
			}
		}
	}
	entries := make([]c.ComponentEntry, 0, len(groups))
	for key, group := range groups {
		entries = append(entries, group.entry(req, key))
	}
	return entries, nil
}

func componentWindow(counts reliabilityCounts, req c.FleetReliabilityRequestV1) c.ComponentWindow {
	w := c.ComponentWindow{Observed: counts.observedDevices, ObservedDays: counts.observedDays, Affected: counts.affectedDevices}
	if counts.passes(req) {
		w.Rate = counts.metrics().AffectedDeviceShare
	}
	return w
}

func (g *libraryCohort) entry(req c.FleetReliabilityRequestV1, key c.ComponentKey) c.ComponentEntry {
	e := c.ComponentEntry{ID: key.ID(), ComponentKey: key, Devices: len(g.members), Current: componentWindow(g.current.counts, req), Previous: componentWindow(g.previous.counts, req)}
	if e.Current.Rate != nil && e.Previous.Rate != nil {
		delta := *e.Current.Rate - *e.Previous.Rate
		e.Trend = &delta
	}
	affected := make(map[string]bool)
	breakdown := make(map[[2]string]*c.ComponentBreakdown)
	for id, d := range g.members {
		d.Current = g.current.devices[id].issues > 0
		d.Previous = g.previous.devices[id].issues > 0
		e.Members = append(e.Members, d)
		b := reliabilityMapEntry(breakdown, [2]string{d.Manufacturer, d.Model})
		b.Manufacturer, b.Model = d.Manufacturer, d.Model
		b.Devices++
		b.Current += intFromBool(d.Current)
		b.Previous += intFromBool(d.Previous)
		if d.Current && d.Manufacturer != "" {
			affected[d.Manufacturer] = true
		}
	}
	e.AcrossMakers = e.Current.Rate != nil && len(affected) >= 2
	for _, b := range breakdown {
		e.Breakdown = append(e.Breakdown, *b)
	}
	slices.SortFunc(e.Breakdown, func(a, b c.ComponentBreakdown) int {
		return cmp.Or(cmp.Compare(a.Manufacturer, b.Manufacturer), cmp.Compare(a.Model, b.Model))
	})
	slices.SortFunc(e.Members, func(a, b c.ComponentDevice) int {
		return cmp.Or(cmp.Compare(intFromBool(b.Current), intFromBool(a.Current)), cmp.Compare(a.ID, b.ID))
	})
	return e
}
