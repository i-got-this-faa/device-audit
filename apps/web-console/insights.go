package webconsole

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// Insights compares issue rates across the maker, model and manufacture year
// recorded at onboarding or in later inventory revisions.
const (
	InsightsGroupMaker     = "maker"
	InsightsGroupModel     = "model"
	InsightsGroupModelYear = "model_year"
	InsightsGroupComponent = "component"

	DefaultInsightsWindowDays = 90
	// An explicit date range may span up to ten years of closed UTC days.
	maxInsightsRangeDays = 3660
	// Ranking gates: a cohort needs this many observed devices and device-days.
	InsightsMinCohortDevices      = 3
	InsightsMinObservedDeviceDays = 30
	maxInsightsCatalogEntries     = 1000
)

var insightsWindowDays = []int{30, 90, 180, 365}

var (
	// ErrInsightsPending means the daily rollups do not yet cover the window.
	ErrInsightsPending = errors.New("hardware insights rollups are pending")
	// ErrInsightsTooLarge means the window holds more device-days than one report reads.
	ErrInsightsTooLarge = errors.New("hardware insights window is too large")
)

// IsInsightsPath reports whether target names the console insights page.
func IsInsightsPath(target string) bool {
	return target == "/console/insights"
}

// HardwareCatalogEntry is one maker, model, year and hardware class combination
// with the number of devices whose latest inventory revision records it.
type HardwareCatalogEntry struct {
	Manufacturer    string `json:"manufacturer"`
	Model           string `json:"model"`
	ManufactureYear int    `json:"manufacture_year"`
	HardwareClass   string `json:"hardware_class,omitempty"`
	Devices         int    `json:"devices"`
}

// StartupSummary counts observed kernel starts across active devices.
type StartupSummary struct {
	Starts   int    `json:"starts"`
	Devices  int    `json:"devices"`
	Unclean  int    `json:"unclean"`
	Timed    int    `json:"timed"`
	MedianMS *int64 `json:"median_ms"`
	P95MS    *int64 `json:"p95_ms"`
}

// InsightsConsole reads filter options and reliability reports for one deployment.
type InsightsConsole interface {
	StartupSummary(ctx context.Context, from, to time.Time) (StartupSummary, error)
	HardwareCatalog(ctx context.Context, limit int) ([]HardwareCatalogEntry, error)
	FleetReliability(ctx context.Context, request contracts.FleetReliabilityRequestV1) (contracts.FleetReliabilityV1, error)
}

// InsightsFilters is the page query. WindowStart and WindowEnd are an
// inclusive range of closed UTC days (YYYY-MM-DD) that replaces WindowDays
// when set. BaselinePrevious compares against the equally long period just
// before the window instead of the rest of the filtered fleet.
type InsightsFilters struct {
	Manufacturer          string `json:"manufacturer"`
	Model                 string `json:"model"`
	ManufactureYear       int    `json:"manufacture_year"`
	MinManufactureYear    int    `json:"min_manufacture_year"`
	MaxManufactureYear    int    `json:"max_manufacture_year"`
	HardwareClass         string `json:"hardware_class"`
	ComponentType         string `json:"component_type"`
	ComponentManufacturer string `json:"component_manufacturer"`
	ComponentModel        string `json:"component_model"`
	GroupID               string `json:"group_id"`
	NetworkSegmentID      string `json:"network_segment_id"`
	GroupBy               string `json:"group_by"`
	WindowDays            int    `json:"window_days"`
	WindowStart           string `json:"window_start"`
	WindowEnd             string `json:"window_end"`
	BaselinePrevious      bool   `json:"baseline_previous"`
}

func (f InsightsFilters) reliability() contracts.ReliabilityFiltersV1 {
	return contracts.ReliabilityFiltersV1{
		Manufacturer: f.Manufacturer, Model: f.Model, ManufactureYear: f.ManufactureYear,
		MinManufactureYear: f.MinManufactureYear, MaxManufactureYear: f.MaxManufactureYear,
		HardwareClass: f.HardwareClass, ComponentType: f.ComponentType,
		ComponentManufacturer: f.ComponentManufacturer, ComponentModel: f.ComponentModel,
		GroupID: f.GroupID, NetworkSegmentID: f.NetworkSegmentID,
	}
}

// window returns the half-open request window. Rollups cover only completed
// days, so a range must end before today.
func (f InsightsFilters) window(now time.Time) (contracts.ReliabilityWindowV1, bool) {
	today := now.UTC().Truncate(24 * time.Hour)
	if f.WindowStart == "" && f.WindowEnd == "" {
		return contracts.ReliabilityWindowV1{Start: today.AddDate(0, 0, -f.WindowDays), End: today}, true
	}
	start, err := time.Parse(time.DateOnly, f.WindowStart)
	if err != nil {
		return contracts.ReliabilityWindowV1{}, false
	}
	last, err := time.Parse(time.DateOnly, f.WindowEnd)
	if err != nil || last.Before(start) || !last.Before(today) || last.Sub(start) >= maxInsightsRangeDays*24*time.Hour {
		return contracts.ReliabilityWindowV1{}, false
	}
	return contracts.ReliabilityWindowV1{Start: start, End: last.AddDate(0, 0, 1)}, true
}

// InsightsView is the console read model. State is one of ready, invalid,
// not-configured, pending, too-large or error.
type InsightsView struct {
	Startup       *StartupSummary        `json:"startup,omitempty"`
	State         string                 `json:"state"`
	Filters       InsightsFilters        `json:"filters"`
	WindowOptions []int                  `json:"window_options"`
	Catalog       []HardwareCatalogEntry `json:"catalog"`
	// CatalogTruncated is true when more combinations exist than Catalog
	// holds, so per-maker sums over Catalog would undercount.
	CatalogTruncated      bool                          `json:"catalog_truncated,omitempty"`
	MinCohortDevices      int                           `json:"min_cohort_devices"`
	MinObservedDeviceDays int                           `json:"min_observed_device_days"`
	Report                *contracts.FleetReliabilityV1 `json:"report,omitempty"`
}

var insightsGroupings = map[string]string{
	InsightsGroupMaker:     contracts.ReliabilityByManufacturer,
	InsightsGroupModel:     contracts.ReliabilityByManufacturerModel,
	InsightsGroupModelYear: contracts.ReliabilityByManufacturerModelYear,
	InsightsGroupComponent: contracts.ReliabilityByComponentMakerModel,
}

// Insights builds the hardware insights page. The window ends at the start of
// the current UTC day because rollups cover only completed days.
func Insights(ctx context.Context, console InsightsConsole, rawQuery string, now time.Time) (*InsightsView, int, error) {
	view := &InsightsView{
		Filters:       InsightsFilters{GroupBy: InsightsGroupMaker, WindowDays: DefaultInsightsWindowDays},
		WindowOptions: insightsWindowDays, Catalog: []HardwareCatalogEntry{},
		MinCohortDevices: InsightsMinCohortDevices, MinObservedDeviceDays: InsightsMinObservedDeviceDays,
	}
	// ParseQuery rejects malformed pairs that URL.Query would silently drop.
	query, err := url.ParseQuery(rawQuery)
	if err != nil || !parseInsightsQuery(query, &view.Filters) {
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	}
	filters := view.Filters.reliability()
	window, ok := view.Filters.window(now)
	request := contracts.FleetReliabilityRequestV1{
		SchemaVersion:       contracts.FleetReliabilityRequestV1Version,
		ReliabilityWindowV1: window,
		GroupBy:             insightsGroupings[view.Filters.GroupBy], Filters: filters,
		MinCohortDevices: InsightsMinCohortDevices, MinObservedDeviceDays: InsightsMinObservedDeviceDays,
	}
	if ok && view.Filters.BaselinePrevious {
		length := window.End.Sub(window.Start)
		request.BaselineWindow = &contracts.ReliabilityWindowV1{Start: window.Start.Add(-length), End: window.Start}
	}
	if !ok || request.Validate() != nil {
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	}
	if console == nil {
		view.State = "not-configured"
		return view, http.StatusOK, nil
	}
	catalog, err := console.HardwareCatalog(ctx, maxInsightsCatalogEntries+1)
	if err != nil {
		view.State = "error"
		return view, http.StatusServiceUnavailable, err
	}
	if len(catalog) > maxInsightsCatalogEntries {
		catalog, view.CatalogTruncated = catalog[:maxInsightsCatalogEntries], true
	}
	view.Catalog = catalog
	// The startup panel is fleet-wide, independent of hardware cohort filters.
	startup, err := console.StartupSummary(ctx, now.UTC().AddDate(0, 0, -30), now.UTC())
	if err == nil {
		view.Startup = &startup
	}
	report, err := console.FleetReliability(ctx, request)
	switch {
	case errors.Is(err, ErrInsightsPending):
		view.State = "pending"
		return view, http.StatusOK, nil
	case errors.Is(err, ErrInsightsTooLarge):
		view.State = "too-large"
		return view, http.StatusOK, nil
	case err != nil:
		view.State = "error"
		return view, http.StatusServiceUnavailable, err
	}
	view.State, view.Report = "ready", &report
	return view, http.StatusOK, nil
}

func parseInsightsQuery(query url.Values, filters *InsightsFilters) bool {
	explicitDays := false
	for key, values := range query {
		if len(values) != 1 {
			return false
		}
		value := values[0]
		var year *int
		var label *string
		switch key {
		case "manufacturer":
			label = &filters.Manufacturer
		case "model":
			label = &filters.Model
		case "class":
			label = &filters.HardwareClass
		case "component_type":
			label = &filters.ComponentType
		case "component_maker":
			label = &filters.ComponentManufacturer
		case "component_model":
			label = &filters.ComponentModel
		case "group":
			label = &filters.GroupID
		case "segment":
			label = &filters.NetworkSegmentID
		case "year":
			year = &filters.ManufactureYear
		case "min_year":
			year = &filters.MinManufactureYear
		case "max_year":
			year = &filters.MaxManufactureYear
		case "from":
			label = &filters.WindowStart
		case "to":
			label = &filters.WindowEnd
		case "baseline":
			if value != "previous" {
				return false
			}
			filters.BaselinePrevious = true
		case "group_by":
			if _, ok := insightsGroupings[value]; !ok {
				return false
			}
			filters.GroupBy = value
		case "days":
			days, err := strconv.Atoi(value)
			if err != nil || !validInsightsWindow(days) {
				return false
			}
			filters.WindowDays = days
			explicitDays = true
		default:
			return false
		}
		switch {
		case label != nil:
			// An empty value would read as "no filter" and hide a typo.
			if value == "" {
				return false
			}
			*label = value
		case year != nil:
			parsed, err := strconv.Atoi(value)
			if err != nil || parsed == 0 {
				return false
			}
			*year = parsed
		}
	}
	// A model name is only meaningful under its maker. A date range needs both
	// ends and replaces the preset period.
	return (filters.Model == "" || filters.Manufacturer != "") &&
		(filters.WindowStart == "") == (filters.WindowEnd == "") &&
		!(explicitDays && filters.WindowStart != "")
}

func validInsightsWindow(days int) bool {
	for _, option := range insightsWindowDays {
		if days == option {
			return true
		}
	}
	return false
}
