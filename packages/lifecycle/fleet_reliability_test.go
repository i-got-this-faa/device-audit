package lifecycle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"reflect"
	"testing"
	"time"

	c "github.com/i-got-this-faa/device-audit/packages/contracts"
)

const reliabilityFixtureDeployment = "synthetic-deployment"

func syntheticReliabilityRequest() c.FleetReliabilityRequestV1 {
	return c.FleetReliabilityRequestV1{
		SchemaVersion:       c.FleetReliabilityRequestV1Version,
		ReliabilityWindowV1: c.ReliabilityWindowV1{Start: reliabilityTestDate(1, 1), End: reliabilityTestDate(1, 5)},
		GroupBy:             c.ReliabilityByManufacturerModelYear, MinCohortDevices: 2, MinObservedDeviceDays: 2,
	}
}

func reliabilityTestDate(month time.Month, day int) time.Time {
	return time.Date(2024, month, day, 0, 0, 0, 0, time.UTC)
}

func syntheticInventory(maker, model string, year int) *c.InventoryV2 {
	return &c.InventoryV2{
		Manufacturer: maker, Model: model, ManufactureYear: year, HardwareClass: "laptop",
		GroupID: "synthetic-group", NetworkSegmentID: "synthetic-segment", Components: []c.ComponentV2{},
	}
}

func syntheticReliabilityDay(id string, month time.Month, day int, inventory *c.InventoryV2, evidence ReliabilityDayEvidence) ReliabilityDay {
	return ReliabilityDay{DeploymentID: reliabilityFixtureDeployment, DeviceID: id,
		Day: reliabilityTestDate(month, day), Inventory: inventory, DeviceEvidence: evidence}
}

func syntheticReliabilityReport(t *testing.T, req c.FleetReliabilityRequestV1, rows []ReliabilityDay) c.FleetReliabilityV1 {
	t.Helper()
	report, err := AggregateFleetReliability(reliabilityFixtureDeployment, req, rows)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestFleetReliabilityCoverageAttributionAndGates(t *testing.T) {
	request := syntheticReliabilityRequest()
	a := syntheticInventory("synthetic a", "series 1", 2020)
	b := syntheticInventory("synthetic b", "series 1", 2023)
	issues := ReliabilityDayEvidence{c.ReliabilityForecast: {Issue: true, FailureModes: []string{"storage"}},
		c.ReliabilityWear: {Issue: true, FailureModes: []string{"storage"}}}
	wear := ReliabilityDayEvidence{c.ReliabilityWear: {}}
	fault := ReliabilityDayEvidence{c.ReliabilityFault: {}}
	rows := []ReliabilityDay{
		syntheticReliabilityDay("one", 1, 1, a, issues),
		syntheticReliabilityDay("one", 1, 2, a, wear),
		syntheticReliabilityDay("one", 1, 3, b, fault), // effective hardware changed
		syntheticReliabilityDay("two", 1, 1, a, fault),
		syntheticReliabilityDay("two", 1, 2, a, nil),
		syntheticReliabilityDay("two", 1, 3, nil, nil), // missing metadata on one day
		syntheticReliabilityDay("three", 1, 1, b, nil), // enrollment without evidence
		syntheticReliabilityDay("four", 1, 1, nil, issues),
		syntheticReliabilityDay("five", 1, 1, nil, nil),      // counts as enrolled
		syntheticReliabilityDay("excluded", 1, 5, a, issues), // exclusive end
	}
	report := syntheticReliabilityReport(t, request, rows)
	if report.Fleet.EnrolledDevices != 5 || report.Fleet.MissingMetadataDevices != 3 ||
		report.Fleet.AnyIssue.ObservedDevices != 3 || report.Fleet.AnyIssue.ObservedDeviceDays != 5 ||
		report.Fleet.AnyIssue.IssueDeviceDays != 2 || len(report.Cohorts) != 2 {
		t.Fatalf("wrong fleet totals: %+v", report.Fleet)
	}
	first, second := report.Cohorts[0], report.Cohorts[1]
	m := first.Summary.AnyIssue
	if first.Key.ManufactureYear != 2020 || m.ObservedDeviceDays != 3 || m.ObservedDevices != 2 ||
		m.IssueDeviceDays != 1 || m.AffectedDevices != 1 || *m.RatePer1000DeviceDays != 1000.0/3 ||
		*m.AffectedDeviceShare != 0.5 || first.LowestIssueRank == nil || *first.LowestIssueRank != 1 ||
		first.HighestIssueRank == nil || *first.HighestIssueRank != 1 || first.Summary.Status != c.ReliabilityComplete ||
		len(first.TopFailureModes) != 2 || first.TopFailureModes[0].Layer != c.ReliabilityWear {
		t.Fatalf("wrong eligible cohort: %+v", first)
	}
	layers := first.Summary.Layers
	if layers[0].ObservedDeviceDays != 1 || *layers[0].RatePer1000DeviceDays != 1000 ||
		layers[1].ObservedDeviceDays != 2 || *layers[1].RatePer1000DeviceDays != 500 ||
		layers[2].ObservedDeviceDays != 1 || *layers[2].RatePer1000DeviceDays != 0 ||
		layers[2].RateCI95.Upper <= 0 || layers[3].RatePer1000DeviceDays != nil || layers[4].AffectedDeviceShare != nil {
		t.Fatalf("wrong layer totals: %+v", layers)
	}
	if second.Key.ManufactureYear != 2023 || second.Summary.EnrolledDevices != 2 ||
		second.Summary.AnyIssue.ObservedDevices != 1 || second.Summary.Status != c.ReliabilityInsufficientEvidence ||
		second.LowestIssueRank != nil || second.HighestIssueRank != nil || second.FleetBaseline != nil || second.Peers != nil {
		t.Fatalf("wrong gated cohort: %+v", second)
	}
	request.MinObservedDeviceDays = 4
	report = syntheticReliabilityReport(t, request, rows)
	if report.Cohorts[0].Summary.Status != c.ReliabilityInsufficientEvidence || report.Cohorts[0].LowestIssueRank != nil {
		t.Fatal("observed-day gate did not apply independently")
	}
}

func TestFleetReliabilityGroupingAndFilters(t *testing.T) {
	request := syntheticReliabilityRequest()
	first := syntheticInventory("synthetic maker", "series 2", 2020)
	first.Components = []c.ComponentV2{
		{ID: "disk-a", Type: "storage", Model: "synthetic disk 1", Manufacturer: "synthetic disk maker"},
		{ID: "disk-b", Type: "storage", Model: "synthetic disk 1", Manufacturer: "synthetic disk maker"},
		{ID: "disk-c", Type: "storage", Model: "Synthetic Disk 2", Manufacturer: ""},
		{ID: "gpu-a", Type: "gpu", Model: "synthetic graphics", Manufacturer: "synthetic gpu maker"},
	}
	second := *first
	second.Model, second.ManufactureYear = "series 3", 2022
	third := *first
	third.ManufactureYear = 2021
	deviceEvidence := ReliabilityDayEvidence{c.ReliabilityDiagnostic: {Issue: true, FailureModes: []string{"storage"}}}
	componentEvidence := ReliabilityDayEvidence{c.ReliabilityWear: {Issue: true, FailureModes: []string{"storage"}}}
	rows := []ReliabilityDay{
		syntheticReliabilityDay("one", 1, 1, first, deviceEvidence),
		syntheticReliabilityDay("one", 1, 2, &third, deviceEvidence),
		syntheticReliabilityDay("two", 1, 1, &second, deviceEvidence),
	}
	rows[0].ComponentEvidence = map[string]ReliabilityDayEvidence{"disk-a": componentEvidence, "disk-b": componentEvidence,
		"disk-c": {c.ReliabilityFault: {Issue: true, FailureModes: []string{"storage"}}}}
	rows[1].ComponentEvidence = map[string]ReliabilityDayEvidence{"disk-b": {c.ReliabilityWear: {}}}
	rows[2].ComponentEvidence = map[string]ReliabilityDayEvidence{"gpu-a": {c.ReliabilityLoad: {}}}

	for _, tc := range []struct {
		group   string
		cohorts int
	}{
		{c.ReliabilityByManufacturer, 1},
		{c.ReliabilityByManufacturerModel, 2},
		{c.ReliabilityByManufacturerModelYear, 3},
		{c.ReliabilityByComponentMakerModel, 2},
	} {
		t.Run(tc.group, func(t *testing.T) {
			request.GroupBy = tc.group
			report := syntheticReliabilityReport(t, request, rows)
			if len(report.Cohorts) != tc.cohorts {
				t.Fatalf("got %d cohorts", len(report.Cohorts))
			}
			if tc.group == c.ReliabilityByComponentMakerModel {
				disk := report.Cohorts[0]
				if report.Fleet.MissingMetadataDevices != 2 || disk.Summary.AnyIssue.ObservedDeviceDays != 2 ||
					disk.Summary.AnyIssue.IssueDeviceDays != 1 || disk.Summary.AnyIssue.ObservedDevices != 1 ||
					len(disk.TopFailureModes) != 1 || disk.TopFailureModes[0].IssueDeviceDays != 1 ||
					disk.Summary.Layers[3].RatePer1000DeviceDays != nil {
					t.Fatalf("wrong component coverage or deduplication: %+v", disk)
				}
			} else if report.Fleet.AnyIssue.IssueDeviceDays != 3 || report.Fleet.MissingMetadataDevices != 0 {
				t.Fatalf("wrong device scope: %+v", report.Fleet)
			}
		})
	}

	request.GroupBy = c.ReliabilityByManufacturerModelYear
	request.Filters = c.ReliabilityFiltersV1{
		Manufacturer: "synthetic maker", Model: "series 2", MinManufactureYear: 2020, MaxManufactureYear: 2021,
		HardwareClass: "laptop", GroupID: "synthetic-group", NetworkSegmentID: "synthetic-segment",
		ComponentType: "storage", ComponentManufacturer: "synthetic disk maker", ComponentModel: "synthetic disk 1",
	}
	report := syntheticReliabilityReport(t, request, rows)
	if len(report.Cohorts) != 2 || report.Fleet.EnrolledDevices != 1 || report.Fleet.AnyIssue.ObservedDeviceDays != 2 {
		t.Fatalf("wrong filtered fleet: %+v", report.Fleet)
	}
	request.Filters.MinManufactureYear, request.Filters.MaxManufactureYear, request.Filters.ManufactureYear = 0, 0, 2020
	if n := len(syntheticReliabilityReport(t, request, rows).Cohorts); n != 1 {
		t.Fatalf("exact year returned %d cohorts", n)
	}
	request.Filters.ComponentManufacturer = "synthetic gpu maker"
	if n := len(syntheticReliabilityReport(t, request, rows).Cohorts); n != 0 {
		t.Fatalf("split component match returned %d cohorts", n)
	}
	request.Filters = c.ReliabilityFiltersV1{ComponentModel: "synthetic disk 2"}
	if n := len(syntheticReliabilityReport(t, request, rows).Cohorts); n != 3 {
		t.Fatalf("legacy normalized component model returned %d cohorts", n)
	}
}

func TestFleetReliabilityOutliersAndTies(t *testing.T) {
	request := syntheticReliabilityRequest()
	request.MinObservedDeviceDays = 10
	request.Start, request.End = reliabilityTestDate(1, 10), reliabilityTestDate(3, 5)
	var rows []ReliabilityDay
	for i, maker := range []string{"synthetic a", "synthetic b", "synthetic c", "synthetic d", "synthetic e"} {
		inventory := syntheticInventory(maker, "series 1", 2020)
		if i == 4 {
			inventory.ManufactureYear = 2021
		}
		for day := 10; day < 30; day++ {
			for device := 0; device < 5; device++ {
				issue := i == 0 || i != 3 && day == 10
				id := fmt.Sprintf("synthetic-%d-%d", i, device)
				rows = append(rows, syntheticReliabilityDay(id, 1, day, inventory,
					ReliabilityDayEvidence{c.ReliabilityLoad: {Issue: issue}}))
			}
		}
	}
	report := syntheticReliabilityReport(t, request, rows)
	outlier := report.Cohorts[0]
	if *outlier.HighestIssueRank != 1 || outlier.FleetBaseline.Direction != "elevated" ||
		outlier.FleetBaseline.Reference.ObservedDeviceDays != 400 ||
		outlier.Peers.Direction != "elevated" || *outlier.Peers.RateRatio != 30 ||
		outlier.Peers.Reference.ObservedDeviceDays != 300 {
		t.Fatalf("wrong outlier: %+v", outlier)
	}
	if report.Cohorts[4].Peers != nil || report.Cohorts[3].Peers.Direction != "reduced" || *report.Cohorts[3].LowestIssueRank != 1 ||
		*report.Cohorts[1].LowestIssueRank != 2 || *report.Cohorts[1].HighestIssueRank != 2 ||
		*report.Cohorts[2].LowestIssueRank != 3 || *report.Cohorts[2].HighestIssueRank != 3 {
		t.Fatal("wrong tie ordering, zero-issue rank, or peer scope")
	}
	if len(outlier.Trends) != 3 || outlier.Trends[0].Summary.Status != c.ReliabilityComplete ||
		outlier.Trends[1].Summary.AnyIssue.RatePer1000DeviceDays != nil ||
		outlier.Trends[1].Summary.Status != c.ReliabilityInsufficientEvidence ||
		!outlier.Trends[2].End.Equal(request.End) {
		t.Fatalf("wrong clipped calendar trend: %+v", outlier.Trends)
	}

	request.BaselineWindow = &c.ReliabilityWindowV1{Start: reliabilityTestDate(1, 1), End: request.Start}
	for day := 1; day <= 5; day++ {
		for device := 0; device < 5; device++ {
			inventory := syntheticInventory("synthetic a", "series 1", 2020)
			rows = append(rows, syntheticReliabilityDay(fmt.Sprintf("synthetic-0-%d", device), 1, day, inventory,
				ReliabilityDayEvidence{c.ReliabilityLoad: {}}))
		}
	}
	report = syntheticReliabilityReport(t, request, rows)
	reference := report.Cohorts[0].FleetBaseline
	if reference == nil || reference.Direction != "elevated" || reference.RateRatio != nil ||
		reference.Reference.ObservedDeviceDays != 25 || report.Cohorts[0].Peers.Direction != "elevated" {
		t.Fatalf("wrong zero-rate historical reference: %+v", reference)
	}

	// Any permutation of the same observations yields the same canonical ordering and values.
	expected, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(358))
	for i := 0; i < 8; i++ {
		rng.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
		actual, err := json.Marshal(syntheticReliabilityReport(t, request, rows))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(actual, expected) {
			t.Fatalf("report changed for permutation %d", i)
		}
	}
	var decoded c.FleetReliabilityV1
	if err := json.Unmarshal(expected, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestFleetReliabilityRejectsInvalidInputs(t *testing.T) {
	request := syntheticReliabilityRequest()
	row := syntheticReliabilityDay("synthetic-one", 1, 1, nil, nil)
	for name, input := range map[string][]ReliabilityDay{
		"duplicate":                         {row, row},
		"foreign deployment outside window": {{DeploymentID: "synthetic-other", DeviceID: row.DeviceID, Day: reliabilityTestDate(4, 1)}},
		"unresolved component": {{DeploymentID: row.DeploymentID, DeviceID: row.DeviceID, Day: row.Day,
			ComponentEvidence: map[string]ReliabilityDayEvidence{"synthetic-disk": {c.ReliabilityWear: {}}}}},
		"unregistered layer": {syntheticReliabilityDay("synthetic-one", 1, 1, nil, ReliabilityDayEvidence{"unexpected": {Issue: true}})},
		"mode without issue": {syntheticReliabilityDay("synthetic-one", 1, 1, nil, ReliabilityDayEvidence{c.ReliabilityWear: {FailureModes: []string{"storage"}}})},
		"unregistered mode":  {syntheticReliabilityDay("synthetic-one", 1, 1, nil, ReliabilityDayEvidence{c.ReliabilityWear: {Issue: true, FailureModes: []string{"unexpected"}}})},
	} {
		t.Run(name, func(t *testing.T) {
			if report, err := AggregateFleetReliability(reliabilityFixtureDeployment, request, input); err == nil || report.SchemaVersion != "" {
				t.Fatalf("expected fail-closed output, got %+v err=%v", report, err)
			}
		})
	}
}

func TestFleetReliabilityUnobservedGolden(t *testing.T) {
	data, err := os.ReadFile("../contracts/fixtures/fleet-reliability/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct {
			Name    string
			Payload json.RawMessage
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, vector := range fixture.Vectors {
		if vector.Name != "synthetic unobserved cohort" {
			continue
		}
		var expected c.FleetReliabilityV1
		if err := json.Unmarshal(vector.Payload, &expected); err != nil {
			t.Fatal(err)
		}
		row := syntheticReliabilityDay("synthetic-one", 1, 1, syntheticInventory("synthetic maker", "synthetic model 1", 2020), nil)
		got := syntheticReliabilityReport(t, expected.Request, []ReliabilityDay{row})
		if !reflect.DeepEqual(got, expected) {
			t.Fatalf("report differs from golden fixture: %+v", got)
		}
		return
	}
	t.Fatal("missing synthetic unobserved cohort fixture")
}

func TestFleetReliabilityConfidenceIntervals(t *testing.T) {
	near := func(got, expected float64) {
		t.Helper()
		if math.Abs(got-expected) > 1e-8 {
			t.Fatalf("got %.10f, want %.10f", got, expected)
		}
	}
	zero := poissonRateCI95(0, 1000)
	near(zero.Lower, 0)
	near(zero.Upper, 3.6888794541)
	one := poissonRateCI95(1, 1000)
	near(one.Lower, 0.0253178080)
	near(one.Upper, 5.5716433909)
	wilson := wilsonCI95(0.5, 10)
	near(wilson.Lower, 0.2365930905)
	near(wilson.Upper, 0.7634069095)
	for _, n := range []int{1, 10, 32, 33, 100, 10000} {
		for _, k := range []int{0, n / 2, n} {
			share := float64(k) / float64(n)
			w := wilsonCI95(share, n)
			p := poissonRateCI95(k, n)
			if w.Lower < 0 || w.Lower > share || w.Upper < share || w.Upper > 1 ||
				p.Lower < 0 || p.Lower > 1000*share || p.Upper < 1000*share {
				t.Fatalf("invalid confidence interval for %d/%d: Wilson=%+v Poisson=%+v", k, n, w, p)
			}
		}
	}
}
