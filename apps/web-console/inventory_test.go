package webconsole

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type fakeReader struct {
	page  contracts.DeviceStatePageV1
	state contracts.DeviceStateV1
	err   error
	after string

	history      contracts.TelemetryHistoryV1
	from, to     time.Time
	historyAfter string
}

func (f *fakeReader) DeviceStates(_ context.Context, after string, _ int) (contracts.DeviceStatePageV1, error) {
	f.after = after
	return f.page, f.err
}

func (f *fakeReader) DeviceState(context.Context, string) (contracts.DeviceStateV1, error) {
	return f.state, f.err
}

func (f *fakeReader) TelemetryHistory(_ context.Context, _ string, from, to time.Time, after string, _ int) (contracts.TelemetryHistoryV1, error) {
	f.from, f.to, f.historyAfter = from, to, after
	return f.history, f.err
}

var evaluatedAt = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func sampledDevice(id, source string, observedAt time.Time, metrics contracts.MetricsV2) contracts.DeviceStateV1 {
	return contracts.DeviceStateV1{DeviceID: id, SigningKeyID: "key:" + id, EnrolledAt: observedAt.Add(-time.Hour), LastSequence: 7,
		Latest: &contracts.LatestSampleV1{Sequence: 7, Source: source, CollectedAt: observedAt, ReceivedAt: observedAt.Add(time.Second),
			RequestSHA256: strings.Repeat("ab", 32), Metrics: metrics, Sensors: contracts.SensorStates(metrics)}}
}

func TestClassifyFreshnessUsesObservedTimeBoundaries(t *testing.T) {
	for _, test := range []struct {
		age  time.Duration
		want Freshness
	}{
		{-time.Minute, FreshnessCurrent}, {0, FreshnessCurrent}, {StaleAfter - time.Nanosecond, FreshnessCurrent},
		{StaleAfter, FreshnessStale}, {OfflineAfter - time.Nanosecond, FreshnessStale}, {OfflineAfter, FreshnessOffline},
	} {
		// A recent receipt must not refresh an old observation.
		latest := &contracts.LatestSampleV1{CollectedAt: evaluatedAt.Add(-test.age), ReceivedAt: evaluatedAt}
		if got := ClassifyFreshness(latest, evaluatedAt); got != test.want {
			t.Errorf("age %s: %s want %s", test.age, got, test.want)
		}
	}
	if got := ClassifyFreshness(nil, evaluatedAt); got != FreshnessNoSample {
		t.Fatalf("no sample: %s", got)
	}
}

func TestEnrolledDevicesListFreshnessUnitsAndProvenance(t *testing.T) {
	cpu, zero := 41.5, 0.0
	metrics := contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &cpu, Unit: "percent"},
		MemoryPercent:  &contracts.MetricV2{Value: &zero, Unit: "percent"},
		BatteryPercent: &contracts.MetricV2{Unit: "percent", MissingReason: "sensor_unavailable"}}
	next := "device:c"
	reader := &fakeReader{page: contracts.DeviceStatePageV1{NextAfter: &next, Devices: []contracts.DeviceStateV1{
		sampledDevice("device:a", "endpoint", evaluatedAt.Add(-30*time.Second), metrics),
		sampledDevice("device:b", "endpoint", evaluatedAt.Add(-5*time.Minute), metrics),
		sampledDevice("device:c", "fixture", evaluatedAt.Add(-time.Hour), metrics),
		{DeviceID: "device:d", Name: "lab-a-001", SigningKeyID: "key:d", EnrolledAt: evaluatedAt},
	}}}
	view, status, err := EnrolledDevices(context.Background(), reader, url.Values{"after": {"device:0"}}, "", evaluatedAt)
	if err != nil || status != http.StatusOK || view.State != "ready" || reader.after != "device:0" {
		t.Fatalf("list: %d %v %+v", status, err, view)
	}
	want := []Freshness{FreshnessCurrent, FreshnessStale, FreshnessOffline, FreshnessNoSample}
	for i, row := range view.Rows {
		if row.Freshness != want[i] {
			t.Errorf("%s: %s want %s", row.ID, row.Freshness, want[i])
		}
	}
	if view.Rows[0].FixtureSource || !view.Rows[2].FixtureSource || view.Rows[3].HasSample {
		t.Fatal("source provenance lost")
	}
	if view.NextURL != "/console/devices?after=device%3Ac" {
		t.Fatalf("next page: %q", view.NextURL)
	}
	sensors := view.Rows[0].Sensors
	if sensors[0].Value != "41.5" || sensors[0].Unit != "percent" || sensors[2].Value != "0" ||
		sensors[4].Value != "Unknown" || !strings.Contains(sensors[4].Explanation, "Sensor unavailable") ||
		sensors[5].Value != "Unknown" || sensors[5].Unit != "celsius" || sensors[5].Explanation != "Not reported in this sample." ||
		sensors[0].Missing != "" || sensors[4].Missing != "sensor_unavailable" || sensors[5].Missing != SensorUnreported {
		t.Fatalf("sensor rendering: %+v", sensors)
	}

	w := httptest.NewRecorder()
	if err := WritePage(w, status, Page{Title: "Devices", Section: "devices", Subject: "viewer", Inventory: view}); err != nil {
		t.Fatal(err)
	}
	body := w.Body.String()
	for _, fragment := range []string{`"FreshnessLabel":"Current"`, `"FreshnessLabel":"Stale"`, `"FreshnessLabel":"Offline"`,
		`"FreshnessLabel":"No sample"`, `"Name":"lab-a-001"`, `"FixtureSource":true`, "5m ago", `"NextURL":"/console/devices?after=`} {
		if !strings.Contains(body, fragment) {
			t.Errorf("list missing %q", fragment)
		}
	}
	if strings.Contains(body, "Synthetic examples") {
		t.Fatal("enrolled list carries the fixture catalogue banner")
	}
	if strings.Contains(body, "before evaluation") {
		t.Fatal("the Last sample column repeats the evaluation wording")
	}
}

func TestEnrolledDeviceDetailShowsHistoricalWarnings(t *testing.T) {
	cpu := 12.0
	state := sampledDevice("device:b", "endpoint", evaluatedAt.Add(-20*time.Minute), contracts.MetricsV2{CPUUtilization: &contracts.MetricV2{Value: &cpu, Unit: "percent"}})
	revoked := evaluatedAt.Add(-time.Minute)
	state.RevokedAt = &revoked
	state.Name = "lab-a-front-desk"
	view, status, err := EnrolledDevices(context.Background(), &fakeReader{state: state}, nil, "device:b", evaluatedAt)
	if err != nil || status != http.StatusOK || view.Detail == nil {
		t.Fatalf("detail: %d %v", status, err)
	}
	w := httptest.NewRecorder()
	if err := WritePage(w, status, Page{Title: "Device detail", Section: "devices", Subject: "viewer", Inventory: view}); err != nil {
		t.Fatal(err)
	}
	body := w.Body.String()
	for _, fragment := range []string{`"Freshness":"offline"`, `"Name":"lab-a-front-desk"`, `"RevokedAt":`, `"Value":"12"`, "Reported by the endpoint.", strings.Repeat("ab", 32)} {
		if !strings.Contains(body, fragment) {
			t.Errorf("detail missing %q", fragment)
		}
	}
}

func TestEnrolledDevicesFailuresShowNoMeasurements(t *testing.T) {
	outage := errors.New("connection refused")
	for _, test := range []struct {
		name   string
		reader DeviceReader
		query  url.Values
		id     string
		status int
		state  string
	}{
		{"outage list", &fakeReader{err: outage}, nil, "", http.StatusServiceUnavailable, "error"},
		{"outage detail", &fakeReader{err: outage}, nil, "device:a", http.StatusServiceUnavailable, "error"},
		{"unknown device", &fakeReader{err: ErrDeviceNotFound}, nil, "device:x", http.StatusNotFound, "not-found"},
		{"bad cursor", &fakeReader{err: ErrDeviceQueryInvalid}, url.Values{"after": {"device:a"}}, "", http.StatusBadRequest, "invalid"},
		{"unknown parameter", &fakeReader{}, url.Values{"limit": {"500"}}, "", http.StatusBadRequest, "invalid"},
		{"repeated cursor", &fakeReader{}, url.Values{"after": {"a", "b"}}, "", http.StatusBadRequest, "invalid"},
		{"detail cursor", &fakeReader{}, url.Values{"after": {"a"}}, "device:a", http.StatusBadRequest, "invalid"},
		{"not configured", nil, nil, "", http.StatusOK, "not-configured"},
		{"empty", &fakeReader{}, nil, "", http.StatusOK, "empty"},
	} {
		view, status, err := EnrolledDevices(context.Background(), test.reader, test.query, test.id, evaluatedAt)
		if status != test.status || view.State != test.state || view.Detail != nil || len(view.Rows) != 0 || (err != nil) != (test.state == "error") {
			t.Errorf("%s: %d %q err=%v", test.name, status, view.State, err)
			continue
		}
		w := httptest.NewRecorder()
		if err := WritePage(w, status, Page{Title: "Devices", Section: "devices", Subject: "viewer", Inventory: view}); err != nil {
			t.Fatal(err)
		}
		body := w.Body.String()
		if !strings.Contains(body, `"State":"`+test.state+`"`) || strings.Contains(body, `"Sensors":`) || strings.Contains(body, "Current") || strings.Contains(body, "Operations laptop") {
			t.Errorf("%s rendered a measurement, freshness or fixture device", test.name)
		}
	}
}

func TestSensorRowsCarryThrottleGPUTemperatureAndByteRates(t *testing.T) {
	throttle, gpuTemp, received := 12.5, 71.0, 1_534_000.0
	sensors := sensorRows(contracts.MetricsV2{
		ThermalThrottlePercent: &contracts.MetricV2{Value: &throttle, Unit: "percent"},
		GPUTemperatureC:        &contracts.MetricV2{Value: &gpuTemp, Unit: "celsius"},
		NetworkReceivedBPS:     &contracts.MetricV2{Value: &received, Unit: "bytes_per_second"},
		NetworkSentBPS:         &contracts.MetricV2{Unit: "bytes_per_second", MissingReason: "sensor_unavailable"},
	}, "Reported by the endpoint.")
	byName := map[string]Sensor{}
	for _, s := range sensors {
		byName[s.Name] = s
	}
	if s := byName["CPU thermal throttle"]; !s.Measured || s.Value != "12.5" || s.Unit != "percent" || s.Display != "" {
		t.Fatalf("throttle = %+v", s)
	}
	if s := byName["GPU temperature"]; !s.Measured || s.Value != "71" || s.Unit != "celsius" {
		t.Fatalf("gpu temperature = %+v", s)
	}
	if s := byName["Network received"]; !s.Measured || s.Value != "1534000" || s.Unit != "bytes_per_second" || s.Display != "1.53 MB/s" {
		t.Fatalf("received = %+v", s)
	}
	if s := byName["Network sent"]; s.Measured || s.Value != "Unknown" || s.Display != "" || s.Unit != "bytes_per_second" {
		t.Fatalf("missing sent rate must stay unknown: %+v", s)
	}
	for v, want := range map[float64]string{0: "0 B/s", 950: "950 B/s", 999.4: "999 B/s", 1500: "1.5 kB/s", 12_340: "12.3 kB/s",
		123_400: "123 kB/s", 999_600: "1 MB/s", 2.5e9: "2.5 GB/s"} {
		if got := byteRate(v); got != want {
			t.Errorf("byteRate(%g) = %q, want %q", v, got, want)
		}
	}
}

func TestEnrolledDeviceDetailCarriesConditionSummary(t *testing.T) {
	throttle := 3.0
	state := conditionDevice(evaluatedAt.Add(-time.Minute))
	state.Latest.Metrics.ThermalThrottlePercent = &contracts.MetricV2{Value: &throttle, Unit: "percent"}
	corrected, uncorrected := 2.0, 0.0
	state.Latest.Condition.Memory = &contracts.MemoryConditionV1{WindowHours: 720,
		CorrectedErrors: &contracts.MetricV2{Value: &corrected, Unit: "count"}, UncorrectedErrors: &contracts.MetricV2{Value: &uncorrected, Unit: "count"}}
	view, status, err := EnrolledDevices(context.Background(), &fakeReader{state: state}, nil, "device:cond", evaluatedAt)
	if err != nil || status != http.StatusOK || view.Detail == nil || view.Detail.Condition == nil {
		t.Fatalf("detail: %d %v %+v", status, err, view.Detail)
	}
	w := httptest.NewRecorder()
	if err := WritePage(w, status, Page{Title: "Device detail", Section: "devices", Subject: "viewer", Inventory: view}); err != nil {
		t.Fatal(err)
	}
	body := w.Body.String()
	for _, fragment := range []string{`"BatteryHealth":"58%"`, `"Wear":"86%"`, `"Signal":"thermal_throttle"`, `"Signal":"corrected_memory_errors"`,
		`"MemoryErrors":{"WindowHours":720,"Corrected":2,"Uncorrected":0}`, `"Key":"cpu","Reported":true,"Checked":true,"Status":"degraded","TopSignal":"CPU thermal throttling"`} {
		if !strings.Contains(body, fragment) {
			t.Errorf("detail missing %q", fragment)
		}
	}
	list, _, err := EnrolledDevices(context.Background(), &fakeReader{page: contracts.DeviceStatePageV1{Devices: []contracts.DeviceStateV1{state}}}, nil, "", evaluatedAt)
	if err != nil || len(list.Rows) != 1 || list.Rows[0].Condition == nil || !list.Rows[0].Condition.Reported {
		t.Fatalf("list carries condition summary: %+v %v", list.Rows, err)
	}
}

type fakeListInventoryReader struct {
	*fakeReader
	inv        map[string]contracts.InventoryRecordV1
	unreadable InventoryLookupErrors
	err        error
	singleHits int
	batchHits  int
	lastIDs    []string
	lastFilter DeviceHardwareFilter
}

func (f *fakeListInventoryReader) LatestDeviceInventory(_ context.Context, deviceID string) (contracts.InventoryRecordV1, bool, error) {
	f.singleHits++
	if f.err != nil {
		return contracts.InventoryRecordV1{}, false, f.err
	}
	rec, ok := f.inv[deviceID]
	return rec, ok, nil
}

func (f *fakeListInventoryReader) LatestDeviceInventories(_ context.Context, deviceIDs []string) (map[string]contracts.InventoryRecordV1, error) {
	f.batchHits++
	f.lastIDs = append([]string(nil), deviceIDs...)
	if f.err != nil {
		return nil, f.err
	}
	out := make(map[string]contracts.InventoryRecordV1, len(deviceIDs))
	for _, id := range deviceIDs {
		if rec, ok := f.inv[id]; ok {
			out[id] = rec
		}
	}
	if len(f.unreadable) > 0 {
		return out, f.unreadable
	}
	return out, nil
}

func (f *fakeListInventoryReader) FilteredDeviceStates(_ context.Context, filter DeviceHardwareFilter, after string, _ int) (contracts.DeviceStatePageV1, error) {
	f.lastFilter = filter
	f.after = after
	if f.fakeReader.err != nil {
		return contracts.DeviceStatePageV1{}, f.fakeReader.err
	}
	page := contracts.DeviceStatePageV1{NextAfter: f.page.NextAfter, Devices: []contracts.DeviceStateV1{}}
	for _, dev := range f.page.Devices {
		rec, ok := f.inv[dev.DeviceID]
		if !ok {
			continue
		}
		if filter.Manufacturer != "" && rec.Inventory.Manufacturer != filter.Manufacturer {
			continue
		}
		if filter.Model != "" && rec.Inventory.Model != filter.Model {
			continue
		}
		page.Devices = append(page.Devices, dev)
	}
	return page, nil
}

func TestEnrolledDevicesListCarriesConditionModelAndGroup(t *testing.T) {
	a := conditionDevice(evaluatedAt.Add(-time.Minute))
	a.DeviceID = "device:a"
	b := sampledDevice("device:b", "endpoint", evaluatedAt.Add(-time.Minute), contracts.MetricsV2{})
	reader := &fakeListInventoryReader{
		fakeReader: &fakeReader{page: contracts.DeviceStatePageV1{Devices: []contracts.DeviceStateV1{a, b}}},
		inv: map[string]contracts.InventoryRecordV1{
			"device:a": {
				DeviceID: "device:a",
				Inventory: contracts.InventoryV2{
					Manufacturer:     "hp",
					Model:            "elitebook 840 g8",
					GroupID:          "group:west",
					NetworkSegmentID: "seg:rack-a",
				},
			},
		},
	}
	view, status, err := EnrolledDevices(context.Background(), reader, nil, "", evaluatedAt)
	if err != nil || status != http.StatusOK || len(view.Rows) != 2 {
		t.Fatalf("list: status=%d err=%v rows=%d", status, err, len(view.Rows))
	}
	if reader.batchHits != 1 || reader.singleHits != 0 || len(reader.lastIDs) != 2 {
		t.Fatalf("expected one batched inventory read for 2 rows: batch=%d single=%d ids=%v", reader.batchHits, reader.singleHits, reader.lastIDs)
	}
	if view.Rows[0].Manufacturer != "hp" || view.Rows[0].HardwareModel != "elitebook 840 g8" ||
		view.Rows[0].GroupID != "group:west" || view.Rows[0].FleetGroupURL != "/console/fleet?scope=group&group_id=group%3Awest" ||
		view.Rows[0].Condition == nil || !view.Rows[0].Condition.Reported {
		t.Fatalf("row 0 missing inventory or condition: %+v", view.Rows[0])
	}
	if view.Rows[1].HasInventory || view.Rows[1].GroupID != "" || view.Rows[1].HardwareModel != "" ||
		view.Rows[1].Condition == nil || view.Rows[1].Condition.Reported {
		t.Fatalf("row 1 invented missing inventory or condition: %+v", view.Rows[1])
	}

	// An inventory batch read error degrades per-row without discarding device rows.
	errReader := &fakeListInventoryReader{fakeReader: reader.fakeReader, err: errors.New("inventory read failed")}
	errView, errStatus, readErr := EnrolledDevices(context.Background(), errReader, nil, "", evaluatedAt)
	if errStatus != http.StatusOK || readErr == nil || len(errView.Rows) != 2 || !errView.Rows[0].InventoryError || !errView.Rows[1].InventoryError {
		t.Fatalf("inventory outage: status=%d err=%v rows=%+v", errStatus, readErr, errView.Rows)
	}
	if errReader.batchHits != 1 || errReader.singleHits != 0 {
		t.Fatalf("expected one failed batch read: batch=%d single=%d", errReader.batchHits, errReader.singleHits)
	}

	// One unreadable stored record marks only its own row; a readable row keeps
	// its inventory and a device with none stays plain.
	c := sampledDevice("device:c", "endpoint", evaluatedAt.Add(-time.Minute), contracts.MetricsV2{})
	mixed := &fakeListInventoryReader{
		fakeReader: &fakeReader{page: contracts.DeviceStatePageV1{Devices: []contracts.DeviceStateV1{a, b, c}}},
		inv:        reader.inv,
		unreadable: InventoryLookupErrors{"device:b": errors.New("invalid stored inventory")},
	}
	mixedView, mixedStatus, mixedErr := EnrolledDevices(context.Background(), mixed, nil, "", evaluatedAt)
	if mixedStatus != http.StatusOK || mixedErr == nil || len(mixedView.Rows) != 3 {
		t.Fatalf("mixed: status=%d err=%v rows=%d", mixedStatus, mixedErr, len(mixedView.Rows))
	}
	if r := mixedView.Rows[0]; r.InventoryError || !r.HasInventory || r.HardwareModel != "elitebook 840 g8" {
		t.Fatalf("readable row lost its inventory: %+v", r)
	}
	if r := mixedView.Rows[1]; !r.InventoryError || r.HasInventory {
		t.Fatalf("unreadable row not marked: %+v", r)
	}
	if r := mixedView.Rows[2]; r.InventoryError || r.HasInventory {
		t.Fatalf("device without inventory marked or invented: %+v", r)
	}
}

func TestEnrolledDevicesHardwareFilterAndPaging(t *testing.T) {
	a := sampledDevice("device:a", "endpoint", evaluatedAt.Add(-time.Minute), contracts.MetricsV2{})
	b := sampledDevice("device:b", "endpoint", evaluatedAt.Add(-time.Minute), contracts.MetricsV2{})
	next := "device:a"
	reader := &fakeListInventoryReader{
		fakeReader: &fakeReader{page: contracts.DeviceStatePageV1{NextAfter: &next, Devices: []contracts.DeviceStateV1{a, b}}},
		inv: map[string]contracts.InventoryRecordV1{
			"device:a": {DeviceID: "device:a", Inventory: contracts.InventoryV2{Manufacturer: "dell", Model: "latitude 5450"}},
			"device:b": {DeviceID: "device:b", Inventory: contracts.InventoryV2{Manufacturer: "acer", Model: "nitro v 15 anv15-51"}},
		},
	}
	view, status, err := EnrolledDevices(context.Background(), reader, url.Values{"manufacturer": {"dell"}, "model": {"latitude 5450"}}, "", evaluatedAt)
	if err != nil || status != http.StatusOK || view.State != "ready" || len(view.Rows) != 1 || view.Rows[0].ID != "device:a" {
		t.Fatalf("filtered list: status=%d err=%v view=%+v", status, err, view)
	}
	if view.FilterManufacturer != "dell" || view.FilterModel != "latitude 5450" {
		t.Fatalf("active filter fields missing: %+v", view)
	}
	if view.NextURL != "/console/devices?after=device%3Aa&manufacturer=dell&model=latitude+5450" {
		t.Fatalf("next URL dropped hardware filter: %q", view.NextURL)
	}
	if reader.lastFilter != (DeviceHardwareFilter{Manufacturer: "dell", Model: "latitude 5450"}) {
		t.Fatalf("filter passed to reader = %+v", reader.lastFilter)
	}

	// Invalid hardware labels and detail-route filters fail closed with 400.
	for _, tc := range []struct {
		query url.Values
		id    string
	}{
		{url.Values{"manufacturer": {"Bad!Maker"}}, ""},
		{url.Values{"model": {"Bad!Model"}}, ""},
		{url.Values{"manufacturer": {"dell"}}, "device:a"},
	} {
		bad, badStatus, badErr := EnrolledDevices(context.Background(), reader, tc.query, tc.id, evaluatedAt)
		if badErr != nil || badStatus != http.StatusBadRequest || bad.State != "invalid" {
			t.Fatalf("query=%v id=%q: status=%d state=%q err=%v", tc.query, tc.id, badStatus, bad.State, badErr)
		}
	}

	// A reader without DeviceFilterReader fails explicitly instead of returning unfiltered rows.
	plainView, plainStatus, plainErr := EnrolledDevices(context.Background(), &fakeReader{}, url.Values{"manufacturer": {"dell"}}, "", evaluatedAt)
	if plainErr == nil || plainStatus != http.StatusServiceUnavailable || plainView.State != "error" {
		t.Fatalf("unsupported filter reader: status=%d state=%q err=%v", plainStatus, plainView.State, plainErr)
	}
}
