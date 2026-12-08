package webconsole

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type fakeInsights struct {
	catalog []HardwareCatalogEntry
	err     error
	request contracts.FleetReliabilityRequestV1
	calls   int
}

func (f *fakeInsights) HardwareCatalog(context.Context, int) ([]HardwareCatalogEntry, error) {
	return f.catalog, nil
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
}

func TestInsightsRejectsInvalidQueriesBeforeReading(t *testing.T) {
	for _, query := range []string{
		"manufacturer=Dell", // labels are canonical lowercase
		"manufacturer=dell&model=serial+number+42",
		"model=latitude+7440", // model needs a maker
		"year=1900",
		"year=abc",
		"days=45",
		"group_by=component",
		"manufacturer=dell&manufacturer=hp",
		"device_id=device:one",
		"manufacturer=%zz",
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
