package controller

import (
	"context"
	"net/http"
	"reflect"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
)

func TestConsoleInsightsCatalogAndReport(t *testing.T) {
	b := newEnrollmentTestBed(t)
	ctx := context.Background()
	const device = "device:synthetic-insights"
	keys := enrollTestDevice(t, b, device)
	insights := b.repo.ConsoleInsights()
	start := reliabilityUTCDate(b.clock.Now())

	catalog, err := insights.HardwareCatalog(ctx, 10)
	if err != nil || len(catalog) != 0 {
		t.Fatalf("catalog without inventory: %+v %v", catalog, err)
	}
	// Only the latest revision supplies filter options.
	writeReliabilityInventory(t, b.repo, device, start, 0, "synthetic old")
	writeReliabilityInventory(t, b.repo, device, start, 1, "synthetic new")
	catalog, err = insights.HardwareCatalog(ctx, 10)
	want := []webconsole.HardwareCatalogEntry{{Manufacturer: "synthetic new", Model: "synthetic model", ManufactureYear: 2024, Devices: 1, ExampleDeviceID: device}}
	if err != nil || !reflect.DeepEqual(catalog, want) {
		t.Fatalf("catalog=%+v err=%v", catalog, err)
	}

	acceptTelemetrySampleWithCondition(t, b, device, keys, 2, start.Add(time.Hour), nil, reliabilityTestCondition(110))
	b.clock.Advance(start.AddDate(0, 0, 1).Add(time.Hour).Sub(b.clock.Now()))
	view, status, err := webconsole.Insights(ctx, insights, "days=30", b.clock.Now())
	if err != nil || status != http.StatusOK || view.State != "pending" {
		t.Fatalf("before rollups: state=%s status=%d err=%v", view.State, status, err)
	}
	finishReliabilityRollups(t, b.repo)
	view, status, err = webconsole.Insights(ctx, insights, "days=30&manufacturer=synthetic+new&group_by=model", b.clock.Now())
	if err != nil || status != http.StatusOK || view.State != "ready" || view.Report == nil {
		t.Fatalf("after rollups: state=%s status=%d err=%v", view.State, status, err)
	}
	report := view.Report
	if len(report.Cohorts) != 1 || report.Cohorts[0].Key.Manufacturer != "synthetic new" || report.Cohorts[0].Key.Model != "synthetic model" ||
		report.Fleet.AnyIssue.ObservedDeviceDays != 1 || report.Fleet.AnyIssue.IssueDeviceDays != 1 ||
		report.Cohorts[0].Summary.Status != "insufficient_evidence" {
		t.Fatalf("report=%+v", report)
	}
}
