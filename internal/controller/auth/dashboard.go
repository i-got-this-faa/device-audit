package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

const (
	dashboardSecondaryDeviceLimit = maximumBudgetDevices
	dashboardSecondaryTimeout     = 2 * time.Second
)

func (s *Service) dashboardOverview(w http.ResponseWriter, r *http.Request) {
	var filter webconsole.OverviewFilter
	if r.URL.RawQuery != "" {
		query := r.URL.Query()
		for key, values := range query {
			if len(values) != 1 || values[0] == "" {
				http.Error(w, "invalid dashboard overview filter", http.StatusBadRequest)
				return
			}
			switch key {
			case "signal":
				if !webconsole.ValidOverviewSignal(values[0]) {
					http.Error(w, "invalid signal filter", http.StatusBadRequest)
					return
				}
				filter.Signal = values[0]
			case "subsystem":
				if !webconsole.ValidOverviewSubsystem(values[0]) {
					http.Error(w, "invalid subsystem filter", http.StatusBadRequest)
					return
				}
				filter.Subsystem = values[0]
			case "freshness":
				if !webconsole.ValidOverviewFreshness(values[0]) {
					http.Error(w, "invalid freshness filter", http.StatusBadRequest)
					return
				}
				filter.Freshness = webconsole.Freshness(values[0])
			case "search":
				if !webconsole.ValidOverviewSearch(values[0]) {
					http.Error(w, "invalid search filter", http.StatusBadRequest)
					return
				}
				filter.Search = strings.TrimSpace(values[0])
			default:
				http.Error(w, "dashboard overview does not accept query parameter "+key, http.StatusBadRequest)
				return
			}
		}
	}
	current, _ := sessionFrom(r.Context())
	admin := current.Role == RoleAdmin
	view, err := webconsole.OverviewFiltered(r.Context(), s.devices, admin, s.now(), filter)
	if err != nil {
		s.logger.Error("dashboard overview read failed", "error", err)
		http.Error(w, "fleet overview unavailable", http.StatusServiceUnavailable)
		return
	}
	snapshot := view.DashboardSnapshot()
	if view.State == "ready" {
		snapshot.Predictions = s.dashboardPredictionsSummary(r.Context(), view.LiveActiveDeviceIDs, view.Partial)
		if admin {
			snapshot.Budget = s.dashboardBudgetSummary(r.Context(), view.LiveActiveDeviceIDs, view.Partial)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(snapshot)
}

func (s *Service) dashboardPredictionsSummary(ctx context.Context, liveDeviceIDs []string, partialFleet bool) *webconsole.DashboardPredictionsSummary {
	reader, ok := s.devices.(webconsole.PredictionReader)
	if !ok {
		return &webconsole.DashboardPredictionsSummary{
			State:       "unconfigured",
			Href:        "/console/devices",
			ActionLabel: "Open devices",
			Message:     "Health predictions are not configured.",
			Fix:         "Enable prediction recording on the controller to track open forecasts.",
		}
	}
	if len(liveDeviceIDs) == 0 {
		return &webconsole.DashboardPredictionsSummary{
			State:       "empty",
			Href:        "/console/devices",
			ActionLabel: "Open devices",
			Message:     "No live devices eligible for predictions.",
			Fix:         "Enroll a live endpoint to record health forecasts.",
		}
	}
	scan := liveDeviceIDs
	partial := partialFleet
	if len(scan) > dashboardSecondaryDeviceLimit {
		scan = scan[:dashboardSecondaryDeviceLimit]
		partial = true
	}
	readCtx, cancel := context.WithTimeout(ctx, dashboardSecondaryTimeout)
	defer cancel()

	var (
		open, critical, degraded, assessed, stale, recorded  int
		modelUnavailable, insufficientEvidence, otherUnknown int
		failed, denied                                       int
		firstErr                                             error
		topDeviceID                                          string
		topSeverity                                          int // 2 = critical, 1 = degraded
	)
	for _, id := range scan {
		latest, err := reader.LatestPrediction(readCtx, id)
		if err != nil {
			if errors.Is(err, webconsole.ErrDeviceNotFound) {
				continue
			}
			failed++
			if errors.Is(err, webconsole.ErrPredictionEvidenceDenied) {
				denied++
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		recorded++
		if latest.CurrentHealth.UnknownReason == health.UnknownReasonModelUnavailable || latest.Record.Health.UnknownReason == health.UnknownReasonModelUnavailable {
			modelUnavailable++
			continue
		}
		if latest.Stale || latest.CurrentHealth.UnknownReason == health.UnknownReasonStaleEvidence {
			stale++
			continue
		}
		switch latest.CurrentHealth.Status {
		case "healthy":
			assessed++
		case "critical":
			assessed++
			open++
			critical++
			if topSeverity < 2 || (topSeverity == 2 && id < topDeviceID) {
				topSeverity = 2
				topDeviceID = id
			}
		case "degraded":
			assessed++
			open++
			degraded++
			if topSeverity < 1 || (topSeverity == 1 && id < topDeviceID) {
				topSeverity = 1
				topDeviceID = id
			}
		default:
			if latest.CurrentHealth.UnknownReason == health.UnknownReasonInsufficientEvidence {
				insufficientEvidence++
			} else {
				otherUnknown++
			}
		}
	}
	if firstErr != nil {
		s.logger.Warn("dashboard predictions summary read failed", "failed", failed, "error", firstErr)
	}
	if failed > 0 && recorded == 0 {
		msg := "Predictions could not be loaded."
		fix := "Refresh or check controller prediction storage."
		if denied > 0 {
			msg = "Prediction evidence failed verification."
			fix = "Inspect a device’s Predictions tab to review evidence integrity."
		}
		return &webconsole.DashboardPredictionsSummary{
			State:       "unavailable",
			Href:        "/console/devices",
			ActionLabel: "Open devices",
			Message:     msg,
			Fix:         fix,
		}
	}
	if recorded == 0 {
		return &webconsole.DashboardPredictionsSummary{
			State:       "empty",
			Href:        "/console/devices",
			ActionLabel: "Open devices",
			Message:     "No predictions recorded yet.",
			Fix:         "Wait for telemetry history or open a device’s Predictions tab.",
		}
	}
	href := "/console/insights"
	actionLabel := "Open insights"
	if topDeviceID != "" {
		href = "/console/devices/" + url.PathEscape(topDeviceID) + "/predictions"
		actionLabel = "Inspect predictions"
	}
	var msg, fix string
	if failed > 0 {
		partial = true
		msg = fmt.Sprintf("Predictions unavailable for %d device(s).", failed)
		fix = "Refresh or inspect affected devices."
	}
	return &webconsole.DashboardPredictionsSummary{
		State:                "ready",
		Open:                 open,
		Critical:             critical,
		Degraded:             degraded,
		Assessed:             assessed,
		ModelUnavailable:     &modelUnavailable,
		InsufficientEvidence: &insufficientEvidence,
		OtherUnknown:         &otherUnknown,
		FullyScored:          !partial && assessed == len(liveDeviceIDs),
		Stale:                stale,
		Partial:              partial,
		Href:                 href,
		ActionLabel:          actionLabel,
		Message:              msg,
		Fix:                  fix,
	}
}

func (s *Service) dashboardBudgetSummary(ctx context.Context, liveDeviceIDs []string, partialFleet bool) *webconsole.DashboardBudgetSummary {
	reader, ok := s.lifecycle.(lifecycleBudgetReader)
	if !ok {
		return &webconsole.DashboardBudgetSummary{
			State:       "unconfigured",
			Href:        "/console/replacement-budget",
			ActionLabel: "Open budget",
			Message:     "Replacement budget is not configured.",
			Fix:         "Configure lifecycle storage to estimate fleet replacement costs.",
		}
	}
	if len(liveDeviceIDs) == 0 {
		return &webconsole.DashboardBudgetSummary{
			State:       "empty",
			Href:        "/console/replacement-budget",
			ActionLabel: "Open budget",
			Message:     "No live devices eligible for replacement budget.",
			Fix:         "Enroll a live device and save lifecycle costs.",
		}
	}
	if partialFleet || len(liveDeviceIDs) > dashboardSecondaryDeviceLimit {
		return &webconsole.DashboardBudgetSummary{
			State:       "empty",
			Href:        "/console/replacement-budget",
			ActionLabel: "Open budget",
			Message:     "Fleet exceeds the 100-device automatic budget limit.",
			Fix:         "Choose a cohort in Replacement budget.",
		}
	}
	readCtx, cancel := context.WithTimeout(ctx, dashboardSecondaryTimeout)
	defer cancel()

	type budgetRecord struct {
		id     string
		saved  webconsole.SavedLifecycleInputs
		action string
	}
	records := make([]budgetRecord, 0, len(liveDeviceIDs))
	currencies := map[string]struct{}{}
	for _, id := range liveDeviceIDs {
		saved, action, _, err := reader.ReplacementBudgetDevice(readCtx, id)
		if err != nil {
			s.logger.Warn("dashboard replacement budget read failed", "device_id", id, "error", err)
			return &webconsole.DashboardBudgetSummary{
				State:       "unavailable",
				Href:        "/console/replacement-budget",
				ActionLabel: "Open budget",
				Message:     "Replacement budget could not be loaded.",
				Fix:         "Refresh or open Replacement budget to retry.",
			}
		}
		if saved.Inputs.Currency != "" && (saved.Inputs.ReplacementCostMajor != nil || saved.Inputs.RepairCostMajor != nil || saved.Inputs.UpgradeCostMajor != nil) {
			currencies[saved.Inputs.Currency] = struct{}{}
		}
		records = append(records, budgetRecord{id: id, saved: saved, action: action})
	}
	if len(currencies) == 0 {
		return &webconsole.DashboardBudgetSummary{
			State:       "empty",
			Href:        "/console/replacement-budget",
			ActionLabel: "Open budget",
			Message:     "No replacement budget priced yet.",
			Fix:         "Save device costs in Lifecycle or open Replacement budget.",
		}
	}
	if len(currencies) > 1 {
		return &webconsole.DashboardBudgetSummary{
			State:       "empty",
			Href:        "/console/replacement-budget",
			ActionLabel: "Open budget",
			Message:     "Saved device costs use multiple currencies.",
			Fix:         "Pick one currency in Replacement budget.",
		}
	}
	var currency string
	for cur := range currencies {
		currency = cur
	}
	items := make([]lifecycle.BudgetDevice, 0, len(records))
	for _, rec := range records {
		items = append(items, budgetInput(rec.id, "", replacementBudgetScope{Currency: currency}, rec.saved, rec.action))
	}
	budget, err := lifecycle.EstimateReplacementBudget(currency, items)
	if err != nil {
		s.logger.Warn("dashboard replacement budget estimate failed", "error", err)
		return &webconsole.DashboardBudgetSummary{
			State:       "unavailable",
			Href:        "/console/replacement-budget",
			ActionLabel: "Open budget",
			Message:     "Replacement budget could not be calculated.",
			Fix:         "Open Replacement budget to review saved costs.",
		}
	}
	if budget.EvidenceLed.Total != nil {
		low, high := budget.EvidenceLed.Total.Low, budget.EvidenceLed.Total.High
		return &webconsole.DashboardBudgetSummary{
			State:       "ready",
			Currency:    currency,
			LowMinor:    &low,
			HighMinor:   &high,
			Complete:    true,
			Replace:     budget.Replace,
			Repair:      budget.Repair,
			Upgrade:     budget.Upgrade,
			Keep:        budget.Keep,
			Unknown:     budget.Unknown,
			Href:        "/console/replacement-budget",
			ActionLabel: "Open budget",
		}
	}
	unpriced := len(budget.EvidenceLed.UnpricedDeviceIDs)
	if budget.EvidenceLed.KnownSubtotal.High > 0 || budget.Keep > 0 {
		low, high := budget.EvidenceLed.KnownSubtotal.Low, budget.EvidenceLed.KnownSubtotal.High
		return &webconsole.DashboardBudgetSummary{
			State:         "ready",
			Currency:      currency,
			LowMinor:      &low,
			HighMinor:     &high,
			Complete:      false,
			Replace:       budget.Replace,
			Repair:        budget.Repair,
			Upgrade:       budget.Upgrade,
			Keep:          budget.Keep,
			Unknown:       budget.Unknown,
			UnpricedCount: unpriced,
			Href:          "/console/replacement-budget",
			ActionLabel:   "Open budget",
			Message:       fmt.Sprintf("Budget excludes %d unpriced device(s).", unpriced),
			Fix:           "Add missing device costs in Replacement budget.",
		}
	}
	return &webconsole.DashboardBudgetSummary{
		State:       "empty",
		Href:        "/console/replacement-budget",
		ActionLabel: "Open budget",
		Message:     "No replacement budget priced yet.",
		Fix:         "Add device costs in Replacement budget.",
	}
}
