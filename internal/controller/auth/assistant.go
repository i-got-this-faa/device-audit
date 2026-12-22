package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/assistant"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// FleetAssistant receives only a validated question and an aggregate read
// model. It cannot execute a console action or access the controller store.
type FleetAssistant interface {
	Explain(context.Context, string, assistant.FleetSummary) (assistant.Explanation, error)
}

func (s *Service) assistantStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Enabled bool `json:"enabled"`
	}{s.assistant != nil && s.devices != nil})
}

var assistantDeviceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func (s *Service) askAssistant(w http.ResponseWriter, r *http.Request) {
	// Reserve time to write a response within the controller's 10-second
	// write deadline, including time spent receiving the question.
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if s.assistant == nil || s.devices == nil {
		http.Error(w, "fleet assistant is disabled", http.StatusServiceUnavailable)
		return
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" || r.URL.RawQuery != "" {
		http.Error(w, "expected a JSON question", http.StatusBadRequest)
		return
	}
	var input struct {
		Question           string `json:"question"`
		PreviousQuestion   string `json:"previous_question,omitempty"`
		DeviceID           string `json:"device_id,omitempty"`
		IncludeReliability bool   `json:"include_reliability,omitempty"`
		IncludeSurveys     bool   `json:"include_surveys,omitempty"`
	}
	// Two 2,000-byte questions may each use up to six JSON bytes per
	// input byte, plus room for the bounded device selector and metadata.
	// A slow sender must not consume the remaining inference budget.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Second))
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 28<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(&struct{}{}) != io.EOF ||
		(input.DeviceID != "" && !assistantDeviceID.MatchString(input.DeviceID)) ||
		strings.TrimSpace(input.Question) == "" || len(strings.TrimSpace(input.Question)) > 2000 || len(strings.TrimSpace(input.PreviousQuestion)) > 2000 {
		http.Error(w, "invalid question", http.StatusBadRequest)
		return
	}
	current, hasSession := sessionFrom(r.Context())
	if input.IncludeSurveys && (!hasSession || current.Role != RoleAdmin) {
		http.Error(w, "survey evidence requires an administrator", http.StatusForbidden)
		return
	}
	if input.IncludeSurveys && input.DeviceID != "" {
		http.Error(w, "survey evidence is fleet-level only", http.StatusBadRequest)
		return
	}
	now := s.now().UTC()
	summary := assistant.FleetSummary{EvaluatedAt: now, PreviousQuestion: input.PreviousQuestion}
	overviewBudget := 2 * time.Second
	if input.DeviceID != "" {
		overviewBudget = 500 * time.Millisecond
	}
	overviewCtx, stopOverview := context.WithTimeout(ctx, overviewBudget)
	view, err := webconsole.Overview(overviewCtx, s.devices, false, now)
	stopOverview()
	if err != nil {
		if input.DeviceID == "" {
			http.Error(w, "fleet data unavailable", http.StatusServiceUnavailable)
			return
		}
		// Device reads are separately scoped. Do not serialize zero-valued
		// fleet counts when the list read could not obtain them.
		summary.FleetUnavailable = true
	} else {
		summary.FleetCounts = &assistant.FleetCounts{
			Total: view.Total, Partial: view.Partial, FixtureDevices: view.FixtureCount,
			Critical: view.Condition.Critical, Degraded: view.Condition.Degraded, ConditionUnknown: view.Condition.UnknownTotal,
		}
		for _, count := range view.Counts {
			switch count.State {
			case webconsole.FreshnessCurrent:
				summary.Current = count.Count
			case webconsole.FreshnessStale:
				summary.Stale = count.Count
			case webconsole.FreshnessOffline:
				summary.Offline = count.Count
			case webconsole.FreshnessNoSample:
				summary.NoSample = count.Count
			case webconsole.FreshnessRevoked:
				summary.Revoked = count.Count
			}
		}
	}
	evidencePath := "/console/devices"
	var deviceName string
	var sources []assistant.Source
	if input.IncludeReliability && input.DeviceID == "" {
		report := s.assistantReliability(ctx, now)
		summary.Reliability = &report
		if report.State != "unavailable" {
			asOf := report.To
			sources = append(sources, assistant.Source{Label: "Fleet reliability report", Path: "/console/insights", Kind: assistant.SourceObserved, AsOf: &asOf})
		}
	}
	if input.IncludeSurveys {
		report, asOf := s.assistantPeripheralSurveySummary(ctx)
		summary.PeripheralSurveys = &report
		if report.State != "unavailable" {
			sources = append(sources, assistant.Source{Label: "Peripheral survey trends", Path: "/console/peripheral-surveys", Kind: assistant.SourceObserved, AsOf: asOf})
		}
	}
	if input.DeviceID != "" {
		deviceCtx, stopDevice := context.WithTimeout(ctx, 1500*time.Millisecond)
		d, err := s.devices.DeviceState(deviceCtx, input.DeviceID)
		stopDevice()
		if errors.Is(err, webconsole.ErrDeviceNotFound) {
			http.Error(w, "no device found", 404)
			return
		}
		if err != nil || d.DeviceID != input.DeviceID {
			http.Error(w, "device data unavailable", 503)
			return
		}
		// Keep the memorable name for the console response only; never send it to the LLM provider.
		deviceName = d.Name
		selected := readAssistantDevice(d)
		var recommendedAt *time.Time
		if current, ok := sessionFrom(ctx); ok && current.Role == RoleAdmin && s.lifecycle != nil {
			lifecycleCtx, stopLifecycle := context.WithTimeout(ctx, 500*time.Millisecond)
			lifecycle, err := s.lifecycle.DeviceLifecycle(lifecycleCtx, input.DeviceID, 0, now)
			stopLifecycle()
			if err == nil && lifecycle.Recommendation != nil && lifecycle.Recommendation.DeviceID == input.DeviceID {
				switch flag := lifecycle.Recommendation.Recommendation.Action; flag {
				case "replace", "retain", "repair", "upgrade", "insufficient_evidence":
					selected.LifecycleRecommendation = flag
					selected.LifecycleCosts = assistantLifecycleCosts(lifecycle.Recommendation.Recommendation.Inputs)
					generated := lifecycle.Recommendation.GeneratedAt.UTC()
					recommendedAt = &generated
				}
			}
		}
		evidencePath += "/" + url.PathEscape(input.DeviceID)
		sources = s.assistantDeviceEvidence(ctx, input.DeviceID, evidencePath, now, &selected)
		summary.Device = &selected
		if selected.LifecycleRecommendation != "" {
			label := "Lifecycle recommendation"
			if selected.LifecycleCosts != nil {
				label = "Lifecycle recommendation and cost estimates"
			}
			sources = append(sources, assistant.Source{Label: label, Path: evidencePath + "/lifecycle", Kind: assistant.SourceEstimate, AsOf: recommendedAt})
		}
	}
	answer, err := s.assistant.Explain(ctx, input.Question, summary)
	if err != nil {
		switch {
		case errors.Is(err, assistant.ErrQuestion):
			http.Error(w, "invalid question", http.StatusBadRequest)
		case errors.Is(err, assistant.ErrBusy):
			http.Error(w, "fleet assistant busy", http.StatusTooManyRequests)
		default:
			http.Error(w, "fleet explanation unavailable", http.StatusBadGateway)
		}
		return
	}
	answer.EvidencePartly = summary.EvidencePartial()
	answer.EvidencePath = evidencePath
	answer.Sources = sources
	answer.Missing = summary.MissingEvidence()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		assistant.Explanation
		DeviceName string `json:"device_name,omitempty"`
	}{Explanation: answer, DeviceName: deviceName})
}

func readAssistantDevice(d contracts.DeviceStateV1) assistant.DeviceSummary {
	out := assistant.DeviceSummary{Revoked: d.RevokedAt != nil}
	if d.Latest == nil {
		return out
	}
	out.CollectedAt = &d.Latest.CollectedAt
	out.Fixture = d.Latest.Source == "fixture"
	m := d.Latest.Metrics
	extract := func(metric *contracts.MetricV2) *float64 {
		if metric == nil {
			return nil
		}
		return metric.Value
	}
	out.CPUPercent = extract(m.CPUUtilization)
	out.MemoryPercent = extract(m.MemoryPercent)
	out.DiskUsedPercent = extract(m.DiskUsedPercent)
	out.BatteryPercent = extract(m.BatteryPercent)
	out.TemperatureC = extract(m.TemperatureC)
	out.NetworkLatencyMS = extract(m.NetworkLatencyMS)
	return out
}
