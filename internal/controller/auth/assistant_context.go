package auth

import (
	"context"
	"math"
	"net/url"
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/assistant"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

// The assistant can use these bounded, viewer-visible observations as evidence.
// Never send console objects directly: these contain opaque IDs, signatures,
// free text, log references and details that belong only in the console.
func (s *Service) assistantDeviceEvidence(ctx context.Context, deviceID, path string, now time.Time, out *assistant.DeviceSummary) []assistant.Source {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var sources []assistant.Source
	const limit = 50
	from := now.Add(-30 * time.Minute)
	page, err := s.devices.TelemetryHistory(ctx, deviceID, from, now, "", limit)
	history := assistant.DeviceHistory{State: "unavailable", From: from, To: now}
	if err == nil && page.DeviceID == deviceID {
		var newest *time.Time
		history.State = "ready"
		history.Partial = page.NextAfter != nil || len(page.Samples) > limit
		for _, sample := range page.Samples[:min(len(page.Samples), limit)] {
			if sample.CollectedAt.Before(from) || !sample.CollectedAt.Before(now) {
				history.Partial = true
				continue
			}
			if sample.Source != "endpoint" {
				history.NonEndpointSamples++
				continue
			}
			history.EndpointSamples++
			assistantLatest(&newest, sample.CollectedAt)
			assistantPeak(&history.PeakCPUPercent, sample.Metrics.CPUUtilization)
			assistantPeak(&history.PeakMemoryPercent, sample.Metrics.MemoryPercent)
			assistantPeak(&history.PeakTemperatureC, sample.Metrics.TemperatureC)
		}
		query := url.Values{"from": {from.Format(time.RFC3339Nano)}, "to": {now.Format(time.RFC3339Nano)}}
		sources = append(sources, assistant.Source{Label: "Recent telemetry", Path: path + "/history?" + query.Encode(),
			Kind: assistant.SourceObserved, AsOf: newest})
	}
	out.History = &history

	inventory := assistant.DeviceInventory{State: "unavailable"}
	if reader, ok := s.devices.(webconsole.DeviceInventoryReader); ok {
		record, found, err := reader.LatestDeviceInventory(ctx, deviceID)
		if err == nil && !found {
			inventory.State = "not_reported"
		}
		if err == nil && found && record.DeviceID == deviceID && len(record.Inventory.Components) <= 64 {
			inventory.State = "ready"
			observedAt := record.ObservedAt.UTC()
			inventory.ObservedAt = &observedAt
			inventory.Components = map[string]int{}
			// Component labels outside this allowlist are free-form. Only their count leaves the service.
			for _, component := range record.Inventory.Components {
				category := component.Type
				switch category {
				case "cpu", "gpu", "memory", "storage", "battery", "network", "display", "keyboard", "mouse":
				default:
					category = "other"
				}
				inventory.Components[category]++
			}
			if year := record.Inventory.ManufactureYear; year >= 1980 && year <= now.Year() {
				inventory.ManufactureYear = year
			}
		}
	}
	out.Inventory = &inventory

	diagnostics := assistant.DeviceDiagnostics{State: "unavailable"}
	if s.diagnostics != nil {
		page, err := s.diagnostics.DeviceDiagnostics(ctx, deviceID, "", limit)
		if err == nil && page.DeviceID == deviceID {
			diagnostics.State = "ready"
			diagnostics.Partial = page.NextAfter != nil || len(page.Assignments) > limit
			diagnostics.StatusCounts = map[string]int{}
			var newest *time.Time
			for _, assignment := range page.Assignments[:min(len(page.Assignments), limit)] {
				if assignment.DeviceID != deviceID {
					diagnostics.Partial = true
					continue
				}
				assistantLatest(&newest, assignment.CreatedAt)
				if assignment.TerminalAt != nil {
					assistantLatest(&newest, *assignment.TerminalAt)
				}
				status := string(assignment.Status)
				switch assignment.Status {
				case workflows.StatusPending, workflows.StatusLeased, workflows.StatusCancelRequested,
					workflows.StatusSucceeded, workflows.StatusFailed, workflows.StatusCancelled,
					workflows.StatusExpired, workflows.StatusRebooted, workflows.StatusRejected:
				default:
					status = "unknown"
				}
				diagnostics.StatusCounts[status]++
			}
			sources = append(sources, assistant.Source{Label: "Diagnostic status", Path: path + "/diagnostics",
				Kind: assistant.SourceObserved, AsOf: newest})
		}
	}
	out.Diagnostics = &diagnostics
	if reader, ok := s.devices.(interface {
		DeviceFaultHistory(context.Context, string, time.Time) (health.FaultHistory, error)
	}); ok {
		history, err := reader.DeviceFaultHistory(ctx, deviceID, now)
		if err == nil && !history.AsOf.IsZero() {
			counts := assistant.FaultCounts{CurrentSampledDays: history.Current.SampledDays, CurrentWindowDays: history.Current.Days,
				BaselineSampledDays: history.Baseline.SampledDays, BaselineWindowDays: history.Baseline.Days}
			for _, f := range history.Faults {
				counts.CurrentReports += f.CurrentReports
				counts.BaselineReports += f.BaselineReports
				if f.Recurrence == health.FaultRecurrent {
					counts.RecurrentFaultTypes++
				}
			}
			out.Faults = &counts
			asOf := history.AsOf.UTC()
			sources = append(sources, assistant.Source{Label: "Reported fault history", Path: path + "/predictions",
				Kind: assistant.SourceObserved, AsOf: &asOf})
		}
	}
	return sources
}

func assistantLatest(newest **time.Time, t time.Time) {
	if !t.IsZero() && (*newest == nil || t.After(**newest)) {
		value := t.UTC()
		*newest = &value
	}
}

func assistantPeak(peak **float64, metric *contracts.MetricV2) {
	if metric != nil && metric.Value != nil && !math.IsNaN(*metric.Value) && !math.IsInf(*metric.Value, 0) &&
		(*peak == nil || *metric.Value > **peak) {
		value := *metric.Value
		*peak = &value
	}
}

func (s *Service) assistantReliability(ctx context.Context, now time.Time) assistant.FleetReliability {
	end := now.UTC().Truncate(24 * time.Hour)
	start := end.AddDate(0, 0, -webconsole.DefaultInsightsWindowDays)
	out := assistant.FleetReliability{State: "unavailable", From: start, To: end}
	if s.insights == nil {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	r, err := s.insights.FleetReliability(ctx, contracts.FleetReliabilityRequestV1{
		SchemaVersion:       contracts.FleetReliabilityRequestV1Version,
		ReliabilityWindowV1: contracts.ReliabilityWindowV1{Start: start, End: end},
		GroupBy:             contracts.ReliabilityByManufacturer, MinCohortDevices: webconsole.InsightsMinCohortDevices,
		MinObservedDeviceDays: webconsole.InsightsMinObservedDeviceDays,
	})
	if err != nil || !r.Request.Start.Equal(start) || !r.Request.End.Equal(end) {
		return out
	}
	switch r.Fleet.Status {
	case contracts.ReliabilityComplete, contracts.ReliabilityInsufficientEvidence:
		out.State = r.Fleet.Status
	default:
		return out
	}
	// Use fleet-level aggregate counts only, never names, cohorts, IDs or faults' evidence digests.
	m := r.Fleet.AnyIssue
	out.Observed, out.ObservedDeviceDays, out.Affected = m.ObservedDevices, m.ObservedDeviceDays, m.AffectedDevices
	if out.State == contracts.ReliabilityComplete {
		out.RatePerThousand = m.RatePer1000DeviceDays
	}
	return out
}

// Only opted-in administrators request this projection. Exclude campaign IDs,
// individual answers and small or sparsely answered campaigns.
// The returned time is the latest close of an included cycle.
func (s *Service) assistantPeripheralSurveySummary(ctx context.Context) (assistant.PeripheralSurveySummary, *time.Time) {
	out := assistant.PeripheralSurveySummary{State: "unavailable"}
	var newest *time.Time
	if s.surveys == nil {
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	campaigns, err := s.surveys.ListPeripheralSurveys(ctx)
	if err != nil {
		return out, nil
	}
	out.State = "no_reportable_cycles"
	if len(campaigns) > 32 {
		campaigns = campaigns[:32]
	}
	for _, c := range campaigns {
		t := c.Trend
		if t.RespondedDevices < 5 || t.RespondedDevices > t.EligibleDevices || c.OpensAt.IsZero() || !c.ClosesAt.After(c.OpensAt) {
			continue
		}
		out.Cycles = append(out.Cycles, assistant.SurveyCycleSummary{
			OpensOn: c.OpensAt.UTC().Format(time.DateOnly), ClosesOn: c.ClosesAt.UTC().Format(time.DateOnly),
			Eligible: t.EligibleDevices, Responded: t.RespondedDevices,
			MonitorIssues:  t.Monitor.Intermittent + t.Monitor.NotWorking,
			KeyboardIssues: t.Keyboard.Intermittent + t.Keyboard.NotWorking,
			MouseIssues:    t.Mouse.Intermittent + t.Mouse.NotWorking,
		})
		assistantLatest(&newest, c.ClosesAt)
		if len(out.Cycles) == 8 {
			break
		}
	}
	if len(out.Cycles) != 0 {
		out.State = "ready"
	}
	return out, newest
}

// assistantLifecycleCosts projects the administrator-entered inputs behind a
// lifecycle recommendation. Values that are not finite and non-negative are
// dropped rather than sent.
func assistantLifecycleCosts(in contracts.CostAgeInputsV2) *assistant.LifecycleCosts {
	if len(in.Currency) != 3 || strings.ToUpper(in.Currency) != in.Currency || strings.Trim(in.Currency, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return nil
	}
	clean := func(v *float64) *float64 {
		if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 {
			return nil
		}
		value := *v
		return &value
	}
	out := &assistant.LifecycleCosts{Currency: in.Currency, AgeMonths: clean(in.AgeMonths), RepairCostMajor: clean(in.RepairCostMajor),
		UpgradeCostMajor: clean(in.UpgradeCostMajor), ReplacementCostMajor: clean(in.ReplacementCostMajor)}
	if out.AgeMonths == nil && out.RepairCostMajor == nil && out.UpgradeCostMajor == nil && out.ReplacementCostMajor == nil {
		return nil
	}
	return out
}
