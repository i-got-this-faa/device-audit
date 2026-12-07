package workflows

import (
	"sort"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	// ForecastDiagnosticPolicyVersion versions the forecast-to-probe mapping,
	// the probability threshold and the bounds below.
	ForecastDiagnosticPolicyVersion = "device-audit.forecast-diagnostic-policy.v1"
	// ForecastDiagnosticMinProbability is the lowest per-category fault forecast
	// probability that launches a diagnostic. Health assessments launch by status.
	ForecastDiagnosticMinProbability = 0.5

	forecastStorageComponent     = "storage:disk-0"
	forecastErrorsLookback       = uint32(3600)
	forecastErrorsMaxEntries     = uint32(64)
	forecastDiagnosticExpiresSec = uint32(3600)
)

// ForecastDiagnosticPlan is one bounded, read-only probe a forecast calls for.
type ForecastDiagnosticPlan struct {
	Category         string
	Probability      float64
	HorizonHours     uint32
	ProbeID          string
	Arguments        contracts.DiagnosticArgumentsV1
	Budget           contracts.DiagnosticBudgetV1
	ExpiresInSeconds uint32
}

// ForecastDiagnosticOptions supplies the verified forecast inputs plus optional
// per-disk attribution and classified fault-recurrence context.
type ForecastDiagnosticOptions struct {
	Health              *contracts.HealthV2
	FeatureVersion      string
	Forecasts           []contracts.FaultForecastV2
	MinProbability      float64
	StorageComponentID  string
	RecurrentFaultTypes int
}

func isStorageFeatureVersion(featureVersion string) bool {
	return featureVersion == contracts.FeatureVersionHDDSMART7DV1 ||
		featureVersion == contracts.FeatureVersionNVMeHealth7DV1
}

// ForecastDiagnosticProbe returns the health-specific probe and bounds for a
// forecast category using the default storage target (storage:disk-0). Only the
// two allowlisted read-only probes are ever selected.
func ForecastDiagnosticProbe(category string) (string, contracts.DiagnosticArgumentsV1, contracts.DiagnosticBudgetV1, bool) {
	return ForecastDiagnosticProbeForComponent(category, "")
}

// ForecastDiagnosticProbeForComponent returns the health-specific probe and
// bounds for a forecast category, targeting storageComponentID when it names a
// valid local OS disk (storage:disk-N) and falling back to storage:disk-0
// otherwise. Only the two allowlisted read-only probes are ever selected.
func ForecastDiagnosticProbeForComponent(category, storageComponentID string) (string, contracts.DiagnosticArgumentsV1, contracts.DiagnosticBudgetV1, bool) {
	switch category {
	case "storage":
		component := forecastStorageComponent
		if storageComponentID != "" {
			if _, err := ParseStorageComponent(storageComponentID); err == nil {
				component = storageComponentID
			}
		}
		return contracts.DiagnosticProbeStorageHealthV1, contracts.DiagnosticArgumentsV1{ComponentID: &component},
			contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 65536}, true
	case "cpu", "gpu", "memory", "battery", "thermal", "network", "fault_recurrence":
		lookback, entries := forecastErrorsLookback, forecastErrorsMaxEntries
		return contracts.DiagnosticProbeSystemErrorsV1, contracts.DiagnosticArgumentsV1{LookbackSeconds: &lookback, MaxEntries: &entries},
			contracts.DiagnosticBudgetV1{WallSeconds: 30, MaxOutputBytes: 262144}, true
	}
	return "", contracts.DiagnosticArgumentsV1{}, contracts.DiagnosticBudgetV1{}, false
}

// PlanForecastDiagnostics returns the probes an available forecast calls for,
// strongest first, ties by category name. At most one plan is made per category.
//
//   - A degraded or critical health assessment from a storage drive-failure
//     model (hdd-smart-7d.v1 or nvme-health-7d.v1) with a known probability and
//     horizon calls for a storage health probe. Unknown and healthy assessments
//     call for nothing.
//   - Any per-category fault forecast at or above minProbability calls for the
//     probe mapped to its category. A category with no mapped probe is dropped.
//
// The caller has already established that the forecast is fresh and evaluated.
func PlanForecastDiagnostics(h *contracts.HealthV2, featureVersion string, forecasts []contracts.FaultForecastV2, minProbability float64) []ForecastDiagnosticPlan {
	return PlanForecastDiagnosticsForOptions(ForecastDiagnosticOptions{
		Health:         h,
		FeatureVersion: featureVersion,
		Forecasts:      forecasts,
		MinProbability: minProbability,
	})
}

// PlanForecastDiagnosticsForOptions extends PlanForecastDiagnostics with exact
// storage:disk-N attribution and bounded system_errors.v1 collection on
// classified fault-recurrence escalations.
func PlanForecastDiagnosticsForOptions(opts ForecastDiagnosticOptions) []ForecastDiagnosticPlan {
	best := map[string]contracts.FaultForecastV2{}
	keep := func(f contracts.FaultForecastV2) {
		if cur, ok := best[f.Category]; !ok || f.Probability > cur.Probability {
			best[f.Category] = f
		}
	}
	h := opts.Health
	if h != nil && isStorageFeatureVersion(opts.FeatureVersion) && (h.Status == "degraded" || h.Status == "critical") &&
		h.Probability != nil && h.HorizonHours != nil && *h.HorizonHours > 0 && h.ProbabilityUnit == "probability" {
		keep(contracts.FaultForecastV2{Category: "storage", Probability: *h.Probability, ProbabilityUnit: "probability", HorizonHours: *h.HorizonHours})
	}
	for _, f := range opts.Forecasts {
		if f.ProbabilityUnit == "probability" && f.Probability >= opts.MinProbability && f.HorizonHours > 0 {
			keep(f)
		}
	}
	if opts.RecurrentFaultTypes > 0 && h != nil && (h.Status == "degraded" || h.Status == "critical") &&
		h.Probability != nil && h.HorizonHours != nil && *h.HorizonHours > 0 && h.ProbabilityUnit == "probability" {
		keep(contracts.FaultForecastV2{Category: "fault_recurrence", Probability: *h.Probability, ProbabilityUnit: "probability", HorizonHours: *h.HorizonHours})
	}
	plans := make([]ForecastDiagnosticPlan, 0, len(best))
	for category, f := range best {
		probe, args, budget, ok := ForecastDiagnosticProbeForComponent(category, opts.StorageComponentID)
		if !ok {
			continue
		}
		plans = append(plans, ForecastDiagnosticPlan{Category: category, Probability: f.Probability, HorizonHours: f.HorizonHours,
			ProbeID: probe, Arguments: args, Budget: budget, ExpiresInSeconds: forecastDiagnosticExpiresSec})
	}
	sort.Slice(plans, func(i, j int) bool {
		if plans[i].Probability != plans[j].Probability {
			return plans[i].Probability > plans[j].Probability
		}
		return plans[i].Category < plans[j].Category
	})
	return plans
}
