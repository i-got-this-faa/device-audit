package lifecycle

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

type LibraryInventory struct {
	ID, Name  string
	Inventory c.InventoryV2
}

type libraryMember struct {
	c.ComponentDevice
	lastSeen time.Time
}

type libraryCohort struct {
	members           map[string]libraryMember
	installed         int
	current, previous reliabilityTally
}

// Current inventory takes precedence for the device label. For a removed
// component, retain the last maker and model recorded while it was installed.
func (g *libraryCohort) addMember(id, name string, inv *c.InventoryV2, day time.Time) {
	if g.members == nil {
		g.members = make(map[string]libraryMember)
	}
	if prior, ok := g.members[id]; ok && (prior.Installed || !day.After(prior.lastSeen)) {
		return
	}
	installed := day.IsZero()
	if installed {
		g.installed++
	}
	g.members[id] = libraryMember{lastSeen: day, ComponentDevice: c.ComponentDevice{
		ID: id, Name: name, Installed: installed, Manufacturer: c.ComponentMaker(inv.Manufacturer), Model: inv.Model,
	}}
}

// ComponentLibrary takes the active device set from today's inventory. Each
// window uses the parts installed on the day of the observation, even when
// the same device-local component ID now refers to a different part.
func ComponentLibrary(deployment string, req c.FleetReliabilityRequestV1, inventory []LibraryInventory, days []ReliabilityDay) ([]c.ComponentEntry, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	groups := make(map[c.ComponentKey]*libraryCohort)
	active := make(map[string]string, len(inventory))
	for _, d := range inventory {
		if err := d.Inventory.Validate(); err != nil {
			return nil, err
		}
		active[d.ID] = d.Name
		for _, part := range d.Inventory.Components {
			if key, ok := c.LibraryKey(part); ok {
				reliabilityMapEntry(groups, key).addMember(d.ID, d.Name, &d.Inventory, time.Time{})
			}
		}
	}
	seen := make(map[reliabilityDayKey]bool)
	for _, day := range days {
		if err := day.validate(deployment); err != nil {
			return nil, err
		}
		name, ok := active[day.DeviceID]
		if !ok || day.Inventory == nil {
			continue
		}
		current := req.Contains(day.Day)
		if !current && (req.BaselineWindow == nil || !req.BaselineWindow.Contains(day.Day)) {
			continue
		}
		dk := reliabilityDayKey{device: day.DeviceID, day: day.Day.Unix()}
		if seen[dk] {
			return nil, fmt.Errorf("duplicate reliability day")
		}
		seen[dk] = true
		combined := make(map[*libraryCohort]*reliabilityEvidence)
		for _, part := range day.Inventory.Components {
			key, ok := c.LibraryKey(part)
			if !ok {
				continue
			}
			group := reliabilityMapEntry(groups, key)
			group.addMember(day.DeviceID, name, day.Inventory, day.Day)
			if evidence := day.ComponentEvidence[part.ID]; len(evidence) > 0 {
				reliabilityMapEntry(combined, group).merge(evidence)
			}
		}
		for group, evidence := range combined {
			if current {
				evidence.addAny(&group.current, day.DeviceID)
			} else {
				evidence.addAny(&group.previous, day.DeviceID)
			}
		}
	}
	entries := make([]c.ComponentEntry, 0, len(groups))
	for key, group := range groups {
		if group.installed == 0 && group.current.counts.observedDevices == 0 && group.previous.counts.observedDevices == 0 {
			continue
		}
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
	e := c.ComponentEntry{ID: key.ID(), ComponentKey: key, Devices: g.installed, Current: componentWindow(g.current.counts, req), Previous: componentWindow(g.previous.counts, req)}
	if e.Current.Rate != nil && e.Previous.Rate != nil {
		delta := *e.Current.Rate - *e.Previous.Rate
		e.Trend = &delta
	}
	affected := make(map[string]bool)
	breakdown := make(map[[2]string]*c.ComponentBreakdown)
	for id, member := range g.members {
		d := member.ComponentDevice
		d.Current = g.current.devices[id].issues > 0
		d.Previous = g.previous.devices[id].issues > 0
		e.Members = append(e.Members, d)
		b := reliabilityMapEntry(breakdown, [2]string{d.Manufacturer, d.Model})
		b.Manufacturer, b.Model = d.Manufacturer, d.Model
		b.Devices += intFromBool(d.Installed)
		b.Removed += intFromBool(!d.Installed)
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
