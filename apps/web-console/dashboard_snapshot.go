package webconsole

import "strconv"

// DashboardSnapshot is the browser projection of the fleet overview. Its
// readings preserve explicit units and distinguish unknown values from zero.
type DashboardSnapshot struct {
	State                  string `json:"state"`
	EvaluatedAt            string `json:"evaluatedAt"`
	Total                  int    `json:"total"`
	Reporting              int    `json:"reporting"`
	Partial                bool   `json:"partial"`
	FixtureCount           int    `json:"fixtureCount"`
	LatestSampleAt         string `json:"latestSampleAt,omitempty"`
	LatestSampleAgeSeconds *int64 `json:"latestSampleAgeSeconds,omitempty"`
	LatestSampleClockAhead bool   `json:"latestSampleClockAhead,omitempty"`
	AttentionCount         int    `json:"attentionCount"`
	// OperationalCount is the queued devices flagged only for disk space,
	// memory or temperature.
	OperationalCount int                          `json:"operationalCount"`
	Averages         []dashboardAverage           `json:"averages,omitempty"`
	Signals          []dashboardSignal            `json:"signals,omitempty"`
	Subsystems       []dashboardSubsystem         `json:"subsystems,omitempty"`
	Predictions      *DashboardPredictionsSummary `json:"predictions,omitempty"`
	Budget           *DashboardBudgetSummary      `json:"budget,omitempty"`
	StaleSeconds     int64                        `json:"staleSeconds"`
	OfflineSeconds   int64                        `json:"offlineSeconds"`
	Counts           []dashboardCount             `json:"counts"`
	Condition        dashboardCondition           `json:"condition"`
	Rows             []dashboardRow               `json:"rows"`
	MoreRows         int                          `json:"moreRows"`
	Filter           *dashboardFilter             `json:"filter,omitempty"`
}

// DashboardPredictionsSummary reports fleet-wide active predictions or why
// prediction data is absent so the rest of the dashboard stays usable.
type DashboardPredictionsSummary struct {
	State                string `json:"state"`
	Open                 int    `json:"open"`
	Critical             int    `json:"critical"`
	Degraded             int    `json:"degraded"`
	Assessed             int    `json:"assessed"`
	ModelUnavailable     *int   `json:"modelUnavailable"`
	InsufficientEvidence *int   `json:"insufficientEvidence"`
	OtherUnknown         *int   `json:"otherUnknown"`
	FullyScored          bool   `json:"fullyScored"`
	Stale                int    `json:"stale"`
	Partial              bool   `json:"partial,omitempty"`
	Href                 string `json:"href,omitempty"`
	ActionLabel          string `json:"actionLabel,omitempty"`
	Message              string `json:"message,omitempty"`
	Fix                  string `json:"fix,omitempty"`
}

// DashboardBudgetSummary reports the admin-only replacement budget estimate or
// why no fleet budget total is available yet.
type DashboardBudgetSummary struct {
	State         string `json:"state"`
	Currency      string `json:"currency,omitempty"`
	LowMinor      *int64 `json:"lowMinor,omitempty"`
	HighMinor     *int64 `json:"highMinor,omitempty"`
	Complete      bool   `json:"complete,omitempty"`
	Replace       int    `json:"replace,omitempty"`
	Repair        int    `json:"repair,omitempty"`
	Upgrade       int    `json:"upgrade,omitempty"`
	Keep          int    `json:"keep,omitempty"`
	Unknown       int    `json:"unknown,omitempty"`
	UnpricedCount int    `json:"unpricedCount,omitempty"`
	Href          string `json:"href,omitempty"`
	ActionLabel   string `json:"actionLabel,omitempty"`
	Message       string `json:"message,omitempty"`
	Fix           string `json:"fix,omitempty"`
}

type dashboardFilter struct {
	Signal    string    `json:"signal,omitempty"`
	Subsystem string    `json:"subsystem,omitempty"`
	Freshness Freshness `json:"freshness,omitempty"`
	Search    string    `json:"search,omitempty"`
}

type dashboardAverage struct {
	Short string `json:"short"`
	Avg   int    `json:"avg"`
	Count int    `json:"count"`
}

type dashboardSignal struct {
	Signal   string `json:"signal"`
	Label    string `json:"label"`
	Tier     string `json:"tier"`
	Critical int    `json:"critical"`
	Degraded int    `json:"degraded"`
	Devices  int    `json:"devices"`
}

type dashboardSubsystem struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	Reporting int    `json:"reporting"`
	Checked   int    `json:"checked"`
	Flagged   int    `json:"flagged"`
	Critical  int    `json:"critical"`
	Degraded  int    `json:"degraded"`
	Average   string `json:"average,omitempty"`
}

type dashboardCount struct {
	State Freshness `json:"state"`
	Label string    `json:"label"`
	Count int       `json:"count"`
}

type dashboardCondition struct {
	Critical    int `json:"critical"`
	Degraded    int `json:"degraded"`
	Healthy     int `json:"healthy"`
	Unknown     int `json:"unknown"`
	NotReported int `json:"notReported"`
}

type dashboardRow struct {
	Name           string    `json:"name,omitempty"`
	ID             string    `json:"id"`
	URL            string    `json:"url"`
	Freshness      Freshness `json:"freshness"`
	FreshnessLabel string    `json:"freshnessLabel"`
	FixtureSource  bool      `json:"fixtureSource"`
	HasSample      bool      `json:"hasSample"`
	Sequence       string    `json:"sequence"`
	AgeLabel       string    `json:"ageLabel"`
	AgeSeconds     int64     `json:"ageSeconds"`
	Marker         string    `json:"marker"`
	Condition      string    `json:"condition"`
	BatteryHealth  string    `json:"batteryHealth,omitempty"`
	SSDWear        string    `json:"ssdWear,omitempty"`
	TopSignal      string    `json:"topSignal,omitempty"`
	TopSignalID    string    `json:"topSignalId,omitempty"`
	TopSignalTier  string    `json:"topSignalTier,omitempty"`
	ActiveSignals  []string  `json:"activeSignals"`
	// FlaggedSubsystems and ReportingSubsystems are SubsystemOrder keys the
	// server graded for this row, so the browser never re-applies thresholds.
	FlaggedSubsystems   []string           `json:"flaggedSubsystems"`
	ReportingSubsystems []string           `json:"reportingSubsystems"`
	Readings            []dashboardReading `json:"readings"`
}

type dashboardReading struct {
	Name  string  `json:"name"`
	Short string  `json:"short"`
	Value *string `json:"value"`
	Unit  string  `json:"unit"`
}

func (v *OverviewView) DashboardSnapshot() DashboardSnapshot {
	condition := v.Condition
	snapshot := DashboardSnapshot{
		State: v.State, EvaluatedAt: v.EvaluatedAt, Total: v.Total, Reporting: v.Reporting, Partial: v.Partial,
		FixtureCount: v.FixtureCount, LatestSampleAt: v.LatestSampleAt, LatestSampleAgeSeconds: v.LatestSampleAgeSeconds,
		LatestSampleClockAhead: v.LatestSampleClockAhead, AttentionCount: v.AttentionCount, OperationalCount: v.OperationalCount,
		Averages:     make([]dashboardAverage, 0, len(v.Averages)),
		Signals:      make([]dashboardSignal, 0, len(v.Signals)),
		Subsystems:   make([]dashboardSubsystem, 0, len(v.Subsystems)),
		StaleSeconds: v.StaleSeconds, OfflineSeconds: v.OfflineSeconds,
		Counts: make([]dashboardCount, 0, len(v.Counts)), Rows: make([]dashboardRow, 0, len(v.Rows)), MoreRows: v.MoreRows,
		Condition: dashboardCondition{Critical: condition.Critical, Degraded: condition.Degraded,
			Healthy: condition.Healthy, Unknown: condition.Unknown, NotReported: condition.NotReported},
	}
	if v.Filter.active() {
		snapshot.Filter = &dashboardFilter{
			Signal:    v.Filter.Signal,
			Subsystem: v.Filter.Subsystem,
			Freshness: v.Filter.Freshness,
			Search:    v.Filter.Search,
		}
	}
	for _, avg := range v.Averages {
		snapshot.Averages = append(snapshot.Averages, dashboardAverage{Short: avg.Short, Avg: avg.Avg, Count: avg.Count})
	}
	for _, sig := range v.Signals {
		snapshot.Signals = append(snapshot.Signals, dashboardSignal{
			Signal: sig.Signal, Label: sig.Label, Tier: sig.Tier,
			Critical: sig.Critical, Degraded: sig.Degraded, Devices: sig.Devices,
		})
	}
	for _, sub := range v.Subsystems {
		snapshot.Subsystems = append(snapshot.Subsystems, dashboardSubsystem{
			Key: sub.Key, Label: sub.Label, Reporting: sub.Reporting, Checked: sub.Checked,
			Flagged: sub.Flagged, Critical: sub.Critical, Degraded: sub.Degraded, Average: sub.Average,
		})
	}
	for _, count := range v.Counts {
		snapshot.Counts = append(snapshot.Counts, dashboardCount{State: count.State, Label: count.Label, Count: count.Count})
	}
	for _, row := range v.Rows {
		status := "not-reported"
		sequence := ""
		if row.HasSample {
			sequence = strconv.FormatUint(row.Sequence, 10)
		}
		if row.Condition.Reported {
			status = row.Condition.Status
		}
		readings := make([]dashboardReading, 0, len(row.Readings))
		for _, reading := range row.Readings {
			var value *string
			if reading.Known {
				value = &reading.Value
			}
			readings = append(readings, dashboardReading{Name: reading.Name, Short: reading.Short, Value: value, Unit: reading.Unit})
		}
		activeSignals := make([]string, 0, len(row.Condition.ActiveSignals))
		for _, hit := range row.Condition.ActiveSignals {
			activeSignals = append(activeSignals, hit.Signal)
		}
		flagged, reporting := []string{}, []string{}
		for _, sub := range row.Condition.Subsystems {
			if sub.Status == "critical" || sub.Status == "degraded" {
				flagged = append(flagged, sub.Key)
			}
			if sub.Reported {
				reporting = append(reporting, sub.Key)
			}
		}
		snapshot.Rows = append(snapshot.Rows, dashboardRow{ID: row.ID, Name: row.Name, URL: row.URL, Freshness: row.Freshness,
			FreshnessLabel: row.FreshnessLabel, FixtureSource: row.FixtureSource, HasSample: row.HasSample, Sequence: sequence,
			AgeLabel: row.AgeLabel, AgeSeconds: row.AgeSeconds, Marker: row.Marker, Condition: status,
			BatteryHealth: row.Condition.BatteryHealth, SSDWear: row.Condition.Wear,
			TopSignal: row.Condition.TopSignal, TopSignalID: row.Condition.TopSignalID,
			TopSignalTier: row.Condition.TopSignalTier, ActiveSignals: activeSignals,
			FlaggedSubsystems: flagged, ReportingSubsystems: reporting, Readings: readings})
	}
	return snapshot
}
