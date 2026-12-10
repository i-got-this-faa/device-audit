package auth

import (
	"context"
	"math"
	"net/url"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/assistant"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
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
			assistantPeak(&history.PeakCPUPercent, sample.Metrics.CPUUtilization)
			assistantPeak(&history.PeakMemoryPercent, sample.Metrics.MemoryPercent)
			assistantPeak(&history.PeakTemperatureC, sample.Metrics.TemperatureC)
		}
		query := url.Values{"from": {from.Format(time.RFC3339Nano)}, "to": {now.Format(time.RFC3339Nano)}}
		sources = append(sources, assistant.Source{Label: "Recent telemetry", Path: path + "/history?" + query.Encode()})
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
			for _, assignment := range page.Assignments[:min(len(page.Assignments), limit)] {
				if assignment.DeviceID != deviceID {
					diagnostics.Partial = true
					continue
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
			sources = append(sources, assistant.Source{Label: "Diagnostic status", Path: path + "/diagnostics"})
		}
	}
	out.Diagnostics = &diagnostics
	return sources
}

func assistantPeak(peak **float64, metric *contracts.MetricV2) {
	if metric != nil && metric.Value != nil && !math.IsNaN(*metric.Value) && !math.IsInf(*metric.Value, 0) &&
		(*peak == nil || *metric.Value > **peak) {
		value := *metric.Value
		*peak = &value
	}
}
