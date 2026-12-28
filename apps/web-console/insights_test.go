package webconsole

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type fakeInsights struct {
	catalog []HardwareCatalogEntry
	limit   int
	err     error
	request contracts.FleetReliabilityRequestV1
	calls   int
}

func (f *fakeInsights) HardwareCatalog(_ context.Context, limit int) ([]HardwareCatalogEntry, error) {
	f.limit = limit
	return f.catalog[:min(limit, len(f.catalog))], nil
}

// A catalog with more combinations than the view holds is flagged, so the
// console does not sum a partial catalog into device counts.
func TestInsightsFlagsTruncatedCatalog(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 30, 0, 0, time.UTC)
	full := make([]HardwareCatalogEntry, maxInsightsCatalogEntries)
	for i := range full {
		full[i] = HardwareCatalogEntry{Manufacturer: "dell", Model: "latitude " + strconv.Itoa(i), Devices: 1}
	}
	console := &fakeInsights{catalog: full}
	view, _, err := Insights(context.Background(), console, "", now)
	if err != nil || view.CatalogTruncated || len(view.Catalog) != maxInsightsCatalogEntries {
		t.Fatalf("exact fit: truncated=%v len=%d err=%v", view.CatalogTruncated, len(view.Catalog), err)
	}
	console.catalog = append(full, HardwareCatalogEntry{Manufacturer: "hp", Model: "elitebook", Devices: 1})
	view, _, err = Insights(context.Background(), console, "", now)
	if err != nil || !view.CatalogTruncated || len(view.Catalog) != maxInsightsCatalogEntries || console.limit != maxInsightsCatalogEntries+1 {
		t.Fatalf("overflow: truncated=%v len=%d limit=%d err=%v", view.CatalogTruncated, len(view.Catalog), console.limit, err)
	}
}

func (f *fakeInsights) FleetReliability(_ context.Context, request contracts.FleetReliabilityRequestV1) (contracts.FleetReliabilityV1, error) {
	f.calls++
	f.request = request
	return contracts.FleetReliabilityV1{SchemaVersion: contracts.FleetReliabilityV1Version, Request: request}, f.err
}

func TestInsightsBuildsReliabilityRequestFromFilters(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 30, 0, 0, time.UTC)
	console := &fakeInsights{catalog: []HardwareCatalogEntry{{Manufacturer: "dell", Model: "latitude 7440", ManufactureYear: 2023, Devices: 4}}}
	view, status, err := Insights(context.Background(), console, "manufacturer=dell&model=latitude+7440&year=2023&group_by=model_year&days=30", now)
	if err != nil || status != http.StatusOK || view.State != "ready" || view.Report == nil {
		t.Fatalf("view=%+v status=%d err=%v", view, status, err)
	}
	r := console.request
	if r.Validate() != nil || r.GroupBy != contracts.ReliabilityByManufacturerModelYear ||
		r.Filters != (contracts.ReliabilityFiltersV1{Manufacturer: "dell", Model: "latitude 7440", ManufactureYear: 2023}) ||
		!r.End.Equal(time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)) || !r.Start.Equal(time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)) ||
		r.BaselineWindow != nil || r.MinCohortDevices != InsightsMinCohortDevices || r.MinObservedDeviceDays != InsightsMinObservedDeviceDays {
		t.Fatalf("request=%+v", r)
	}
	if len(view.Catalog) != 1 || view.Filters.WindowDays != 30 || view.Filters.GroupBy != InsightsGroupModelYear {
		t.Fatalf("view filters=%+v catalog=%+v", view.Filters, view.Catalog)
	}

	view, _, _ = Insights(context.Background(), console, "", now)
	if view.Filters.GroupBy != InsightsGroupMaker || console.request.GroupBy != contracts.ReliabilityByManufacturer ||
		console.request.End.Sub(console.request.Start) != DefaultInsightsWindowDays*24*time.Hour {
		t.Fatalf("defaults view=%+v request=%+v", view.Filters, console.request)
	}

	query := "class=laptop&min_year=2020&max_year=2023&component_type=storage&component_maker=samsung" +
		"&component_model=pm9a1&group=group:finance&segment=segment:hq&group_by=component" +
		"&from=2026-01-01&to=2026-03-31&baseline=previous"
	view, status, err = Insights(context.Background(), console, query, now)
	if err != nil || status != http.StatusOK || view.State != "ready" {
		t.Fatalf("full filters: view=%+v status=%d err=%v", view, status, err)
	}
	r = console.request
	want := contracts.ReliabilityFiltersV1{HardwareClass: "laptop", MinManufactureYear: 2020, MaxManufactureYear: 2023,
		ComponentType: "storage", ComponentManufacturer: "samsung", ComponentModel: "pm9a1",
		GroupID: "group:finance", NetworkSegmentID: "segment:hq"}
	start, end := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	if r.Validate() != nil || r.Filters != want || r.GroupBy != contracts.ReliabilityByComponentMakerModel ||
		!r.Start.Equal(start) || !r.End.Equal(end) || r.BaselineWindow == nil ||
		!r.BaselineWindow.End.Equal(start) || !r.BaselineWindow.Start.Equal(start.Add(-end.Sub(start))) {
		t.Fatalf("full filters request=%+v baseline=%+v", r, r.BaselineWindow)
	}
	if view.Filters.WindowStart != "2026-01-01" || view.Filters.WindowEnd != "2026-03-31" || !view.Filters.BaselinePrevious {
		t.Fatalf("full filters view=%+v", view.Filters)
	}
}

func TestInsightsRejectsInvalidQueriesBeforeReading(t *testing.T) {
	for _, query := range []string{
		"manufacturer=Dell", // labels are canonical lowercase
		"manufacturer=dell&model=serial+number+42",
		"model=latitude+7440", // model needs a maker
		"year=1900",
		"year=abc",
		"days=45",
		"group_by=hostname",
		"manufacturer=dell&manufacturer=hp",
		"device_id=device:one",
		"manufacturer=%zz",
		"manufacturer=",
		"class=tablet",
		"year=2022&min_year=2020",
		"min_year=2024&max_year=2020",
		"component_model=SN+5CG1234567",
		"group=Has+Spaces",
		"from=2026-01-01",                       // a range needs both ends
		"from=2026-01-01&to=2099-01-31",         // not a closed day yet
		"from=2026-02-01&to=2026-01-01",         // reversed
		"from=2026-01-01&to=2026-01-31&days=30", // range and preset together
		"from=2026-1-1&to=2026-01-31",
		"from=2010-01-01&to=2026-01-31", // more than 3,660 days
		"baseline=fleet",
	} {
		console := &fakeInsights{}
		view, status, err := Insights(context.Background(), console, query, time.Now())
		if err != nil || status != http.StatusBadRequest || view.State != "invalid" || console.calls != 0 {
			t.Fatalf("%q: state=%s status=%d calls=%d err=%v", query, view.State, status, console.calls, err)
		}
	}
}

func TestInsightsReportsUnavailableStates(t *testing.T) {
	if view, status, err := Insights(context.Background(), nil, "", time.Now()); err != nil || status != http.StatusOK || view.State != "not-configured" {
		t.Fatalf("nil console: %+v %d %v", view, status, err)
	}
	for want, cause := range map[string]error{"pending": ErrInsightsPending, "too-large": ErrInsightsTooLarge} {
		view, status, err := Insights(context.Background(), &fakeInsights{err: cause}, "", time.Now())
		if err != nil || status != http.StatusOK || view.State != want || view.Report != nil {
			t.Fatalf("%s: %+v %d %v", want, view, status, err)
		}
	}
	failure := errors.New("database down")
	view, status, err := Insights(context.Background(), &fakeInsights{err: failure}, "", time.Now())
	if !errors.Is(err, failure) || status != http.StatusServiceUnavailable || view.State != "error" || view.Report != nil {
		t.Fatalf("failure: %+v %d %v", view, status, err)
	}
}

func (*fakeInsights) StartupSummary(context.Context, time.Time, time.Time) (StartupSummary, error) {
	return StartupSummary{}, nil
}
