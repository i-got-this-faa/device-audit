package health

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type pipelineRow struct {
	Date        string `json:"date"`
	SMART5Raw   *int64 `json:"smart_5_raw"`
	SMART9Raw   *int64 `json:"smart_9_raw"`
	SMART197Raw *int64 `json:"smart_197_raw"`
}

type pipelineCase struct {
	Name     string                    `json:"name"`
	Anchor   string                    `json:"anchor"`
	Rows     []pipelineRow             `json:"rows"`
	Expected contracts.FeatureVectorV1 `json:"expected"`
}

func pipelineCases(t *testing.T) []pipelineCase {
	t.Helper()
	data, err := os.ReadFile("../contracts/fixtures/features/pipeline-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		FeatureVersion string         `json:"feature_version"`
		Tolerance      float64        `json:"tolerance"`
		Cases          []pipelineCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if file.FeatureVersion != contracts.FeatureVersionHDDSMART7DV1 || file.Tolerance != contracts.FeatureTolerance || len(file.Cases) == 0 {
		t.Fatal("missing or incompatible pipeline cases")
	}
	return file.Cases
}

func at(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// closeVectors holds values to the recorded tolerance and everything else exactly.
// It compares copies, so a caller may reuse both vectors.
func closeVectors(a, b contracts.FeatureVectorV1) bool {
	if len(a.Features) != len(b.Features) {
		return false
	}
	a.Features, b.Features = slices.Clone(a.Features), slices.Clone(b.Features)
	for i := range a.Features {
		x, y := a.Features[i], b.Features[i]
		if (x.Value == nil) != (y.Value == nil) {
			return false
		}
		if x.Value != nil && math.Abs(*x.Value-*y.Value) > contracts.FeatureTolerance+contracts.FeatureTolerance*math.Abs(*y.Value) {
			return false
		}
		a.Features[i].Value, b.Features[i].Value = nil, nil
	}
	return reflect.DeepEqual(a, b)
}

const hdd = contracts.FeatureVersionHDDSMART7DV1

func hddReading(at time.Time, smart5, smart9, smart197 *int64) DriveReading {
	return DriveReading{ObservedAt: at, Counters: contracts.FeatureSampleV1{SMART5Raw: smart5, SMART9Raw: smart9, SMART197Raw: smart197}}
}

func readings(t *testing.T, rows []pipelineRow, clock string) []DriveReading {
	t.Helper()
	var result []DriveReading
	for _, r := range rows {
		result = append(result, hddReading(at(t, r.Date+"T"+clock+"Z"), r.SMART5Raw, r.SMART9Raw, r.SMART197Raw))
	}
	return result
}

// The endpoint builds its window from timestamped readings, the trainer from daily
// rows. Both must give the vector the hand-written cases expect.
func TestPreprocessMatchesSharedPipelineCases(t *testing.T) {
	for _, c := range pipelineCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			asOf := at(t, c.Anchor+"T23:59:59Z")
			got, err := Preprocess(asOf, hdd, readings(t, c.Rows, "12:00:00"))
			if err != nil {
				t.Fatal(err)
			}
			if err := got.Validate(); err != nil {
				t.Fatal(err)
			}
			if !closeVectors(got, c.Expected) {
				t.Fatalf("got %+v\nwant %+v", got, c.Expected)
			}
		})
	}
}

func TestPreprocessKeepsTheLatestNonNullReadingOfEachDay(t *testing.T) {
	var base pipelineCase
	for _, c := range pipelineCases(t) {
		if c.Name == "complete week" {
			base = c
		}
	}
	all := readings(t, base.Rows, "12:00:00")
	ptr := func(v int64) *int64 { return &v }
	for _, r := range base.Rows {
		all = append(all,
			// Earlier the same day with different values, and later with nulls: neither wins.
			hddReading(at(t, r.Date+"T03:00:00Z"), ptr(777), ptr(777), ptr(777)),
			DriveReading{ObservedAt: at(t, r.Date+"T18:00:00Z")},
		)
	}
	asOf := at(t, base.Anchor+"T23:59:59Z")
	got, err := Preprocess(asOf, hdd, all)
	if err != nil {
		t.Fatal(err)
	}
	if !closeVectors(got, base.Expected) {
		t.Fatalf("intra-day noise changed the vector: %+v", got)
	}
	// Input order does not matter.
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	reversed, err := Preprocess(asOf, hdd, all)
	if err != nil || !closeVectors(reversed, base.Expected) {
		t.Fatalf("reversed input changed the vector: %v", err)
	}
}

func TestPreprocessNeverReadsAfterAsOf(t *testing.T) {
	ptr := func(v int64) *int64 { return &v }
	for _, c := range pipelineCases(t) {
		if c.Name != "complete week" {
			continue
		}
		all := readings(t, c.Rows, "12:00:00")
		// 0.4 s after asOf lies in the same whole second but is still the future.
		all = append(all, hddReading(at(t, c.Anchor+"T23:59:59.4Z"), ptr(9999), ptr(9999), ptr(9999)))
		got, err := Preprocess(at(t, c.Anchor+"T23:59:59.1Z"), hdd, all)
		if err != nil || !closeVectors(got, c.Expected) {
			t.Fatalf("a reading after asOf changed the vector: %v", err)
		}
	}
}

func TestPreprocessMergesCountersObservedInTheSameSecond(t *testing.T) {
	ptr := func(v int64) *int64 { return &v }
	asOf := at(t, "2013-11-07T23:59:59Z")
	var all []DriveReading
	for day := 1; day <= 7; day++ {
		moment := time.Date(2013, 11, day, 6, 0, 0, 0, time.UTC)
		// SMART 5 and 9 come from separate readings that share one whole second.
		all = append(all,
			hddReading(moment.Add(100*time.Millisecond), ptr(int64(day)), nil, nil),
			hddReading(moment.Add(600*time.Millisecond), nil, ptr(int64(100+day)), nil),
		)
	}
	got, err := Preprocess(asOf, hdd, all)
	if err != nil {
		t.Fatal(err)
	}
	if got.Features[0].Value == nil || got.Features[2].Value == nil || got.Features[4].Value != nil {
		t.Fatalf("counters from one second were not both read: %+v", got.Features)
	}
	if math.Abs(*got.Features[1].Value-math.Log1p(6)) > 1e-12 {
		t.Fatalf("SMART 5 delta %v", *got.Features[1].Value)
	}
}

// A 15 s sampler yields 40,320 readings in seven days; the contract caps a window
// at 10,080 samples, so the endpoint must reduce before it builds one.
func TestPreprocessAcceptsMoreReadingsThanTheWindowContractCaps(t *testing.T) {
	asOf := at(t, "2013-11-07T23:59:59Z")
	var all []DriveReading
	for moment := asOf.AddDate(0, 0, -8); !moment.After(asOf); moment = moment.Add(15 * time.Second) {
		all = append(all, DriveReading{ObservedAt: moment})
	}
	if len(all) <= contracts.MaxFeatureSamples {
		t.Fatalf("test needs more than %d readings, has %d", contracts.MaxFeatureSamples, len(all))
	}
	got, err := Preprocess(asOf, hdd, all)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != contracts.FeatureStatusIncomplete || got.Features[0].MissingReason != contracts.FeatureMissingNoObservation {
		t.Fatalf("all-null readings must be no_observation: %+v", got.Features[0])
	}
}

func TestPreprocessRejectsAnAsOfOutsideTheContractRange(t *testing.T) {
	if _, err := Preprocess(time.Time{}, hdd, nil); err == nil {
		t.Fatal("accepted the zero time")
	}
}

// Telemetry without a condition block carries no SMART counter, so the declared
// outcome is an incomplete vector that a model cannot read.
func TestTelemetryYieldsAnIncompleteVectorThatNeverReachesAModel(t *testing.T) {
	data, err := os.ReadFile("../contracts/fixtures/telemetry/v2-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Valid     bool            `json:"valid"`
			Telemetry json.RawMessage `json:"telemetry"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	var all []DriveReading
	var latest time.Time
	for _, v := range file.Vectors {
		if !v.Valid {
			continue
		}
		var telemetry contracts.TelemetryV2
		if err := json.Unmarshal(v.Telemetry, &telemetry); err != nil {
			t.Fatal(err)
		}
		if telemetry.Condition != nil {
			continue
		}
		if obs := DriveReadingsFromTelemetry(telemetry); len(obs) != 0 {
			t.Fatalf("telemetry without condition gave drive readings %+v", obs)
		}
		all = append(all, DriveReading{ObservedAt: telemetry.CollectedAt})
		if telemetry.CollectedAt.After(latest) {
			latest = telemetry.CollectedAt
		}
	}
	if len(all) == 0 {
		t.Fatal("no valid telemetry")
	}
	got, err := Preprocess(latest, hdd, all)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != contracts.FeatureStatusIncomplete {
		t.Fatalf("telemetry produced a %s vector", got.Status)
	}
	for _, f := range got.Features {
		if f.Value != nil || f.MissingReason != contracts.FeatureMissingNoObservation {
			t.Fatalf("%s is not no_observation: %+v", f.Name, f)
		}
	}
	if _, err := ModelInput(got); !errors.Is(err, ErrIncompleteFeatures) {
		t.Fatalf("incomplete vector reached a model: %v", err)
	}
}

func TestModelInputReturnsTheFrozenOrderOnlyForACompleteVector(t *testing.T) {
	for _, c := range pipelineCases(t) {
		values, err := ModelInput(c.Expected)
		if c.Expected.Status == contracts.FeatureStatusComplete {
			if err != nil || len(values) != len(c.Expected.Features) || values[0] != *c.Expected.Features[0].Value {
				t.Fatalf("%s: %v %v", c.Name, values, err)
			}
			continue
		}
		if !errors.Is(err, ErrIncompleteFeatures) || values != nil {
			t.Fatalf("%s: incomplete vector gave %v, %v", c.Name, values, err)
		}
	}
	reordered := pipelineCases(t)[0].Expected
	reordered.Features = append([]contracts.FeatureValueV1{reordered.Features[1], reordered.Features[0]}, reordered.Features[2:]...)
	if _, err := ModelInput(reordered); err == nil || errors.Is(err, ErrIncompleteFeatures) {
		t.Fatalf("a reordered vector was read: %v", err)
	}
}

func TestDriveReadingsFromTelemetryRoutesEachDriveByMediumAndBus(t *testing.T) {
	at := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	n := func(v float64, unit string) *contracts.MetricV2 { return &contracts.MetricV2{Value: &v, Unit: unit} }
	denied := &contracts.MetricV2{Unit: "count", MissingReason: "permission_denied"}
	sample := contracts.TelemetryV2{CollectedAt: at, Condition: &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version,
		Batteries: []contracts.BatteryConditionV1{}, Storage: []contracts.StorageConditionV1{
			{ID: "disk-0", MediaType: "ssd", BusType: "nvme", PowerOnHours: n(10, "hours"), PercentageUsed: n(3, "percent"),
				TemperatureC: n(41.7, "celsius"), CriticalWarningFlags: n(0, "bitmask")},
			{ID: "disk-3", MediaType: "ssd", BusType: "sata", PowerOnHours: n(77, "hours")},
			{ID: "disk-2", MediaType: "hdd", BusType: "sata", ReallocatedSectors: n(99, "count")},
			{ID: "disk-1", MediaType: "hdd", BusType: "sata", ReallocatedSectors: n(8, "count"), PowerOnHours: n(30210, "hours"), PendingSectors: denied},
		}}}
	got := DriveReadingsFromTelemetry(sample)
	if len(got) != 3 {
		t.Fatalf("a SATA SSD has no feature contract and must be skipped: %+v", got)
	}
	nvme, hdd2, hdd1 := got[0], got[1], got[2]
	if v, _ := nvme.Drive.FeatureVersion(); v != contracts.FeatureVersionNVMeHealth7DV1 ||
		*nvme.Reading.Counters.PowerOnHours != 10 || *nvme.Reading.Counters.TemperatureC != 41 ||
		*nvme.Reading.Counters.CriticalWarningFlags != 0 || nvme.Reading.Counters.MediaErrors != nil || nvme.Reading.Counters.SMART9Raw != nil {
		t.Fatalf("nvme reading = %+v", nvme)
	}
	if hdd2.Drive.ID != "disk-2" || *hdd2.Reading.Counters.SMART5Raw != 99 || hdd2.Reading.Counters.SMART9Raw != nil {
		t.Fatalf("second hard disk = %+v", hdd2)
	}
	c := hdd1.Reading.Counters
	if c.SMART5Raw == nil || *c.SMART5Raw != 8 || c.SMART9Raw == nil || *c.SMART9Raw != 30210 || c.SMART197Raw != nil || c.PowerOnHours != nil {
		t.Fatalf("hard disk reading = %+v", c)
	}
}

func TestPreprocessDrivesBuildsOneVectorPerDriveAndPicksTheFirstHardDiskForTheModel(t *testing.T) {
	asOf := time.Date(2026, 12, 7, 23, 0, 0, 0, time.UTC)
	n := func(v float64, unit string) *contracts.MetricV2 { return &contracts.MetricV2{Value: &v, Unit: unit} }
	var observations []DriveObservation
	for day := 0; day < contracts.FeatureWindowDays; day++ {
		moment := asOf.AddDate(0, 0, day-contracts.FeatureWindowDays+1).Add(-time.Hour)
		nvme := contracts.StorageConditionV1{ID: "disk-0", MediaType: "ssd", BusType: "nvme",
			PercentageUsed: n(float64(10+day), "percent"), AvailableSpare: n(100, "percent"), MediaErrors: n(0, "count"),
			UnsafeShutdowns: n(4, "count"), PowerOnHours: n(float64(1000+24*day), "hours"), TemperatureC: n(float64(40+day%3*20), "celsius"),
			CriticalWarningFlags: n(0, "bitmask"), WarningTemperatureMinutes: n(0, "minutes"), CriticalTemperatureMinutes: n(0, "minutes"),
			ErrorLogEntries: n(float64(day), "count")}
		storage := []contracts.StorageConditionV1{nvme,
			{ID: "disk-2", MediaType: "hdd", BusType: "sata", ReallocatedSectors: n(5, "count"), PowerOnHours: n(9, "hours"), PendingSectors: n(0, "count")},
		}
		if day >= 3 {
			// A second hard disk attached mid-week has incomplete history.
			storage = append(storage, contracts.StorageConditionV1{ID: "disk-1", MediaType: "hdd", BusType: "usb",
				ReallocatedSectors: n(0, "count"), PowerOnHours: n(1, "hours"), PendingSectors: n(0, "count")})
		}
		observations = append(observations, DriveReadingsFromTelemetry(contracts.TelemetryV2{CollectedAt: moment,
			Condition: &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Storage: storage}})...)
	}
	drives, err := PreprocessDrives(asOf, observations)
	if err != nil {
		t.Fatal(err)
	}
	if len(drives) != 3 || drives[0].Drive.ID != "disk-0" || drives[1].Drive.ID != "disk-1" || drives[2].Drive.ID != "disk-2" {
		t.Fatalf("drives = %+v", drives)
	}
	if v := drives[0].Vector; v.FeatureVersion != contracts.FeatureVersionNVMeHealth7DV1 || v.Status != contracts.FeatureStatusComplete ||
		math.Abs(*v.Features[12].Value-math.Log1p(80)) > 1e-12 || math.Abs(*v.Features[1].Value-math.Log1p(6)) > 1e-12 {
		t.Fatalf("nvme vector = %+v", v)
	}
	if v := drives[1].Vector; v.Status != contracts.FeatureStatusIncomplete || v.Features[0].MissingReason != contracts.FeatureMissingIncompleteHistory {
		t.Fatalf("mid-week disk vector = %+v", v)
	}
	model, err := HDDModelFeatures(asOf, drives)
	if err != nil || model.Status != contracts.FeatureStatusIncomplete {
		t.Fatalf("the model reads the first hard disk by ID, disk-1: %+v %v", model, err)
	}
	if model, err = HDDModelFeatures(asOf, drives[:1]); err != nil || model.FeatureVersion != hdd ||
		model.Features[0].MissingReason != contracts.FeatureMissingNoObservation {
		t.Fatalf("an NVMe-only device must give a no_observation HDD vector: %+v %v", model, err)
	}
	if _, err := ModelInput(drives[2].Vector); err != nil {
		t.Fatalf("complete HDD vector: %v", err)
	}
}

func TestPreprocessDrivesDropsOutOfWindowDrivesAndRoutesNVMeBusFirst(t *testing.T) {
	if fv, ok := (Drive{ID: "disk-0", MediaType: "hdd", BusType: "nvme"}).FeatureVersion(); !ok || fv != contracts.FeatureVersionNVMeHealth7DV1 {
		t.Fatalf("hdd+nvme drive routed to (%q, %v), want nvme-health-7d.v1", fv, ok)
	}
	asOf := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	n := func(v float64, unit string) *contracts.MetricV2 { return &contracts.MetricV2{Value: &v, Unit: unit} }
	var obs []DriveObservation
	// Stale removable disk-0 only observed 10 days ago (outside 7-day window).
	obs = append(obs, DriveReadingsFromTelemetry(contracts.TelemetryV2{
		CollectedAt: asOf.AddDate(0, 0, -10),
		Condition: &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Storage: []contracts.StorageConditionV1{
			{ID: "disk-0", MediaType: "hdd", BusType: "usb", ReallocatedSectors: n(0, "count"), PowerOnHours: n(10, "hours"), PendingSectors: n(0, "count")},
		}},
	})...)
	// Live internal disk-1 observed across all 7 days in window.
	for d := -6; d <= 0; d++ {
		obs = append(obs, DriveReadingsFromTelemetry(contracts.TelemetryV2{
			CollectedAt: asOf.AddDate(0, 0, d),
			Condition: &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Storage: []contracts.StorageConditionV1{
				{ID: "disk-1", MediaType: "hdd", BusType: "sata", ReallocatedSectors: n(0, "count"), PowerOnHours: n(float64(100+24*(d+6)), "hours"), PendingSectors: n(0, "count")},
			}},
		})...)
	}
	drives, err := PreprocessDrives(asOf, obs)
	if err != nil {
		t.Fatal(err)
	}
	if len(drives) != 1 || drives[0].Drive.ID != "disk-1" || drives[0].Vector.Status != contracts.FeatureStatusComplete {
		t.Fatalf("expected stale disk-0 omitted and disk-1 complete, got %+v", drives)
	}
}
