package assistant

import "fmt"

// MissingEvidence lists, in plain English, the gaps in a snapshot that an
// operator should know about before relying on an answer. The controller
// returns this list itself so the model cannot omit or soften it.
func (s FleetSummary) MissingEvidence() []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	plural := func(n int, one, many string) string {
		if n == 1 {
			return one
		}
		return many
	}
	switch {
	case s.FleetUnavailable:
		add("Fleet-wide counts could not be read for this answer.")
	case s.FleetCounts != nil:
		if s.Partial {
			add("Fleet counts cover only part of the fleet.")
		}
		if s.NoSample > 0 {
			add("%d %s not sent any telemetry yet.", s.NoSample, plural(s.NoSample, "device has", "devices have"))
		}
		if s.ConditionUnknown > 0 {
			add("%d %s no condition data. That does not mean healthy.", s.ConditionUnknown, plural(s.ConditionUnknown, "device has", "devices have"))
		}
		if s.FixtureDevices > 0 {
			add("%d %s synthetic fixture data, not real readings.", s.FixtureDevices, plural(s.FixtureDevices, "device reports", "devices report"))
		}
	}
	if r := s.Reliability; r != nil {
		switch r.State {
		case "unavailable":
			add("The fleet reliability report could not be read.")
		case "insufficient_evidence":
			add("The fleet reliability report does not have enough observed device-days for a rate.")
		}
	}
	if p := s.PeripheralSurveys; p != nil {
		switch p.State {
		case "unavailable":
			add("Peripheral survey trends could not be read.")
		case "no_reportable_cycles":
			add("No recent peripheral survey had at least five responses.")
		}
	}
	if d := s.Device; d != nil {
		if d.Revoked {
			add("This device's enrollment is revoked.")
		}
		if d.Fixture {
			add("This device reports synthetic fixture data, not real readings.")
		}
		if d.CollectedAt == nil {
			add("This device has not sent a reading yet.")
		}
		if h := d.History; h != nil {
			switch {
			case h.State != "ready":
				add("Recent telemetry history could not be read.")
			case h.EndpointSamples == 0:
				add("No endpoint telemetry arrived in the last 30 minutes.")
			case h.Partial:
				add("Only part of the last 30 minutes of telemetry was read.")
			}
		}
		if i := d.Inventory; i != nil {
			switch i.State {
			case "not_reported":
				add("This device has not reported a hardware inventory.")
			case "unavailable":
				add("The hardware inventory could not be read.")
			}
		}
		if g := d.Diagnostics; g != nil {
			switch {
			case g.State != "ready":
				add("Diagnostic status could not be read.")
			case g.Partial:
				add("Only the 50 most recent diagnostic statuses were read.")
			}
		}
		if d.Faults == nil {
			add("Reported fault history is unavailable.")
		}
	}
	return out
}
