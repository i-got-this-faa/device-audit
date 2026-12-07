package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

func conditionSample(at time.Time, storage ...contracts.StorageConditionV1) contracts.TelemetryV2 {
	return contracts.TelemetryV2{DeviceID: "device:a", CollectedAt: at,
		Condition: &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Storage: storage}}
}

func metric(v float64) *contracts.MetricV2 { return &contracts.MetricV2{Value: &v, Unit: "count"} }

// A week of samples from an HDD and an NVMe drive fills one ring per drive.
// The queued job scores the hard disk and the NVMe drive keeps its own vector.
func TestServiceInferenceKeepsAWeekPerDrive(t *testing.T) {
	w := &serviceInference{queue: make(chan inferenceSample, 1), drives: map[health.Drive]*[contracts.FeatureWindowDays]health.DriveReading{}}
	start := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	for day := range contracts.FeatureWindowDays {
		at := start.AddDate(0, 0, day)
		hdd := contracts.StorageConditionV1{ID: "disk-1", MediaType: "hdd", BusType: "sata",
			ReallocatedSectors: metric(0), PowerOnHours: metric(float64(100 + 24*day)), PendingSectors: metric(0)}
		nvme := contracts.StorageConditionV1{ID: "disk-0", MediaType: "ssd", BusType: "nvme", MediaErrors: metric(float64(day))}
		w.observe(conditionSample(at, hdd, nvme), "digest", at)
		// A later sample the same day with a null counter keeps the earlier value.
		nvme.MediaErrors = nil
		nvme.ErrorLogEntries = metric(3)
		w.next = at.Add(time.Hour)
		w.observe(conditionSample(at.Add(time.Minute), hdd, nvme), "digest", at.Add(time.Minute))
		<-w.queue
	}
	if len(w.drives) != 2 {
		t.Fatalf("drives = %d", len(w.drives))
	}
	last := start.AddDate(0, 0, contracts.FeatureWindowDays-1)
	w.next = time.Time{}
	w.observe(conditionSample(last.Add(2*time.Minute)), "digest", last.Add(2*time.Minute))
	job := <-w.queue
	vector, err := sampleHDDFeatures(job)
	if err != nil || vector.FeatureVersion != contracts.FeatureVersionHDDSMART7DV1 || vector.Status != contracts.FeatureStatusComplete {
		t.Fatalf("hdd vector %+v %v", vector, err)
	}
	drives, err := health.PreprocessDrives(job.at, job.observations)
	if err != nil || len(drives) != 2 || drives[0].Drive.BusType != "nvme" {
		t.Fatalf("drives %+v %v", drives, err)
	}
	if f := drives[0].Vector.Features[4]; f.Name != "media_errors.last" || f.Value == nil {
		t.Fatalf("media_errors lost to a later null reading: %+v", f)
	}
	if f := drives[0].Vector.Features[19]; f.Name != "error_log_entries.last" || f.Value == nil {
		t.Fatalf("the later reading's error_log_entries was not merged: %+v", f)
	}
}

// The ring holds at most MaxConditionStorageV1 drives; a drive unseen for a
// whole window gives up its place to a new one.
func TestServiceInferenceBoundsDrives(t *testing.T) {
	w := &serviceInference{queue: make(chan inferenceSample, 1), drives: map[health.Drive]*[contracts.FeatureWindowDays]health.DriveReading{}}
	at := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)
	var storage []contracts.StorageConditionV1
	for i := range contracts.MaxConditionStorageV1 {
		storage = append(storage, contracts.StorageConditionV1{ID: fmt.Sprintf("disk-%02d", i), MediaType: "ssd", BusType: "nvme", MediaErrors: metric(0)})
	}
	w.observe(conditionSample(at, storage...), "digest", at)
	extra := contracts.StorageConditionV1{ID: "disk-99", MediaType: "hdd", BusType: "usb", PowerOnHours: metric(1)}
	w.observe(conditionSample(at.Add(time.Hour), extra), "digest", at.Add(time.Hour))
	if len(w.drives) != contracts.MaxConditionStorageV1 || w.drives[health.Drive{ID: "disk-99", MediaType: "hdd", BusType: "usb"}] != nil {
		t.Fatalf("ring grew past the bound: %d", len(w.drives))
	}
	later := at.AddDate(0, 0, contracts.FeatureWindowDays)
	w.observe(conditionSample(later, extra), "digest", later)
	if len(w.drives) != 1 || w.drives[health.Drive{ID: "disk-99", MediaType: "hdd", BusType: "usb"}] == nil {
		t.Fatalf("stale drives were not forgotten: %d", len(w.drives))
	}
}
