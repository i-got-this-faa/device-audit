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

	DefaultInsightsWindowDays = 90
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

// InsightsConsole reads filter options and reliability reports for one deployment.
type InsightsConsole interface {
	HardwareCatalog(ctx context.Context, limit int) ([]HardwareCatalogEntry, error)
	FleetReliability(ctx context.Context, request contracts.FleetReliabilityRequestV1) (contracts.FleetReliabilityV1, error)
}

type InsightsFilters struct {
	Manufacturer    string `json:"manufacturer"`
	Model           string `json:"model"`
	ManufactureYear int    `json:"manufacture_year"`
	GroupBy         string `json:"group_by"`
	WindowDays      int    `json:"window_days"`
}

// InsightsView is the console read model. State is one of ready, invalid,
// not-configured, pending, too-large or error.
type InsightsView struct {
	State                 string                        `json:"state"`
	Filters               InsightsFilters               `json:"filters"`
	WindowOptions         []int                         `json:"window_options"`
	Catalog               []HardwareCatalogEntry        `json:"catalog"`
	MinCohortDevices      int                           `json:"min_cohort_devices"`
	MinObservedDeviceDays int                           `json:"min_observed_device_days"`
	Report                *contracts.FleetReliabilityV1 `json:"report,omitempty"`
}

var insightsGroupings = map[string]string{
	InsightsGroupMaker:     contracts.ReliabilityByManufacturer,
	InsightsGroupModel:     contracts.ReliabilityByManufacturerModel,
	InsightsGroupModelYear: contracts.ReliabilityByManufacturerModelYear,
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
	filters := contracts.ReliabilityFiltersV1{Manufacturer: view.Filters.Manufacturer, Model: view.Filters.Model,
		ManufactureYear: view.Filters.ManufactureYear}
	if filters.Validate() != nil {
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	}
	if console == nil {
		view.State = "not-configured"
		return view, http.StatusOK, nil
	}
	catalog, err := console.HardwareCatalog(ctx, maxInsightsCatalogEntries)
	if err != nil {
		view.State = "error"
		return view, http.StatusServiceUnavailable, err
	}
	view.Catalog = catalog
	end := now.UTC().Truncate(24 * time.Hour)
	request := contracts.FleetReliabilityRequestV1{
		SchemaVersion:       contracts.FleetReliabilityRequestV1Version,
		ReliabilityWindowV1: contracts.ReliabilityWindowV1{Start: end.AddDate(0, 0, -view.Filters.WindowDays), End: end},
		GroupBy:             insightsGroupings[view.Filters.GroupBy], Filters: filters,
		MinCohortDevices: InsightsMinCohortDevices, MinObservedDeviceDays: InsightsMinObservedDeviceDays,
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
	for key, values := range query {
		if len(values) != 1 {
			return false
		}
		value := values[0]
		switch key {
		case "manufacturer":
			filters.Manufacturer = value
		case "model":
			filters.Model = value
		case "year":
			year, err := strconv.Atoi(value)
			if err != nil || year == 0 {
				return false
			}
			filters.ManufactureYear = year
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
		default:
			return false
		}
	}
	// A model name is only meaningful under its maker.
	return filters.Model == "" || filters.Manufacturer != ""
}

func validInsightsWindow(days int) bool {
	for _, option := range insightsWindowDays {
		if days == option {
			return true
		}
	}
	return false
}
