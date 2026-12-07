package health

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// ErrIncompleteFeatures means a counter has no value on some window day. A model
// must not read the vector; the caller reports an unknown prediction instead.
var ErrIncompleteFeatures = errors.New("feature vector is incomplete")

// Drive names one physical storage device as condition.v1 reports it. A drive
// whose medium or bus changes between samples is a different Drive.
type Drive struct {
	ID, MediaType, BusType string
}

// FeatureVersion returns the frozen feature version this drive is preprocessed
// under. Hard disks use hdd-smart-7d.v1 (ATA SMART 5/9/197) and NVMe drives use
// nvme-health-7d.v1 (log page 02h). A SATA SSD or an unknown medium has no
// trained feature contract, so it stays with condition-rules.v1 only.
func (d Drive) FeatureVersion() (string, bool) {
	switch {
	case d.BusType == "nvme":
		return contracts.FeatureVersionNVMeHealth7DV1, true
	case d.MediaType == "hdd":
		return contracts.FeatureVersionHDDSMART7DV1, true
	default:
		return "", false
	}
}

// DriveReading is one observation of one drive's counters. Counters holds only
// the fields of the drive's feature version; its ObservedAt is ignored. Nil is
// not observed, never zero.
type DriveReading struct {
	ObservedAt time.Time
	Counters   contracts.FeatureSampleV1
}

// DriveObservation is one drive's reading from one telemetry sample.
type DriveObservation struct {
	Drive   Drive
	Reading DriveReading
}

// DriveReadingsFromTelemetry splits a sample's condition.v1 block into one
// reading per drive that has a feature version, in report order. A sample
// without condition yields none. Host uptime and disk_used_percent are never
// substitutes for a drive counter (features-v1.md).
func DriveReadingsFromTelemetry(t contracts.TelemetryV2) []DriveObservation {
	if t.Condition == nil {
		return nil
	}
	var out []DriveObservation
	for i := range t.Condition.Storage {
		s := &t.Condition.Storage[i]
		drive := Drive{ID: s.ID, MediaType: s.MediaType, BusType: s.BusType}
		version, ok := drive.FeatureVersion()
		if !ok {
			continue
		}
		reading := DriveReading{ObservedAt: t.CollectedAt}
		c := &reading.Counters
		if version == contracts.FeatureVersionHDDSMART7DV1 {
			c.SMART5Raw = counter(s.ReallocatedSectors)
			c.SMART9Raw = counter(s.PowerOnHours)
			c.SMART197Raw = counter(s.PendingSectors)
		} else {
			c.PercentageUsed = counter(s.PercentageUsed)
			c.AvailableSparePercent = counter(s.AvailableSpare)
			c.MediaErrors = counter(s.MediaErrors)
			c.UnsafeShutdowns = counter(s.UnsafeShutdowns)
			c.PowerOnHours = counter(s.PowerOnHours)
			c.TemperatureC = counter(s.TemperatureC)
			c.CriticalWarningFlags = counter(s.CriticalWarningFlags)
			c.WarningTemperatureMinutes = counter(s.WarningTemperatureMinutes)
			c.CriticalTemperatureMinutes = counter(s.CriticalTemperatureMinutes)
			c.ErrorLogEntries = counter(s.ErrorLogEntries)
		}
		out = append(out, DriveObservation{Drive: drive, Reading: reading})
	}
	return out
}

// counter truncates a metric to a whole counter. A null or negative value
// (a sub-zero drive temperature) is not observed rather than clamped.
func counter(m *contracts.MetricV2) *int64 {
	if m == nil || m.Value == nil || *m.Value < 0 {
		return nil
	}
	v := int64(*m.Value)
	return &v
}

// Preprocess returns the frozen featureVersion vector for what the endpoint
// held at asOf. The contract caps a window at 10,080 samples, far fewer than a
// 15 s sampler yields in seven days, so this keeps only each counter's latest
// reading per UTC day. That is exactly the value rule 3 of features-v1.md picks,
// so the vector is the same. A reading after asOf is never read. A tie between
// readings of one counter at the same instant goes to the later one in the slice.
func Preprocess(asOf time.Time, featureVersion string, readings []DriveReading) (contracts.FeatureVectorV1, error) {
	names, err := contracts.FeatureCountersV1(featureVersion)
	if err != nil {
		return contracts.FeatureVectorV1{}, fmt.Errorf("preprocess features: %w", err)
	}
	asOf = asOf.UTC()
	asOfSecond := asOf.Truncate(time.Second)
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	start := end.AddDate(0, 0, -(contracts.FeatureWindowDays - 1))

	type pick struct {
		at    time.Time
		value int64
		ok    bool
	}
	latest := make([][contracts.FeatureWindowDays]pick, len(names))
	for _, r := range readings {
		at := r.ObservedAt.UTC()
		if at.Before(start) || at.After(asOf) {
			continue
		}
		day := int(at.Truncate(time.Second).Sub(start) / (24 * time.Hour))
		for i := range names {
			if v := r.Counters.CounterV1(featureVersion, i); v != nil && (!latest[i][day].ok || !at.Before(latest[i][day].at)) {
				latest[i][day] = pick{at, *v, true}
			}
		}
	}

	// One sample per observed second; each holds the counters picked at it.
	bySecond := map[time.Time]*contracts.FeatureSampleV1{}
	for i := range latest {
		for _, p := range latest[i] {
			if !p.ok {
				continue
			}
			second := p.at.Truncate(time.Second)
			sample := bySecond[second]
			if sample == nil {
				sample = &contracts.FeatureSampleV1{ObservedAt: second.Format(time.RFC3339)}
				bySecond[second] = sample
			}
			value := p.value
			sample.SetCounterV1(featureVersion, i, &value)
		}
	}
	samples := make([]contracts.FeatureSampleV1, 0, len(bySecond))
	for _, s := range bySecond {
		samples = append(samples, *s)
	}
	slices.SortFunc(samples, func(a, b contracts.FeatureSampleV1) int { return strings.Compare(a.ObservedAt, b.ObservedAt) })

	vector, err := contracts.FeatureWindowV1{
		SchemaVersion:  contracts.FeatureWindowV1Version,
		FeatureVersion: featureVersion,
		AsOf:           asOfSecond.Format(time.RFC3339),
		Samples:        samples,
	}.Features()
	if err != nil {
		return contracts.FeatureVectorV1{}, fmt.Errorf("preprocess features: %w", err)
	}
	return vector, nil
}

// DriveFeatures is one drive's frozen feature vector.
type DriveFeatures struct {
	Drive  Drive
	Vector contracts.FeatureVectorV1
}

// PreprocessDrives groups observations by drive and preprocesses each under
// its own feature version. The result is ordered by drive ID, medium and bus,
// and holds at most contracts.MaxConditionStorageV1 drives: when a week of
// drive swaps reports more, the first ones in that order are kept.
func PreprocessDrives(asOf time.Time, observations []DriveObservation) ([]DriveFeatures, error) {
	asOfUTC := asOf.UTC()
	end := time.Date(asOfUTC.Year(), asOfUTC.Month(), asOfUTC.Day(), 0, 0, 0, 0, time.UTC)
	start := end.AddDate(0, 0, -(contracts.FeatureWindowDays - 1))
	byDrive := map[Drive][]DriveReading{}
	for _, o := range observations {
		obsAt := o.Reading.ObservedAt.UTC()
		if o.Reading.ObservedAt.IsZero() || obsAt.Before(start) || obsAt.After(asOfUTC) {
			continue
		}
		byDrive[o.Drive] = append(byDrive[o.Drive], o.Reading)
	}
	drives := slices.SortedFunc(maps.Keys(byDrive), compareDrives)
	if len(drives) > contracts.MaxConditionStorageV1 {
		drives = drives[:contracts.MaxConditionStorageV1]
	}
	out := make([]DriveFeatures, 0, len(drives))
	for _, d := range drives {
		version, _ := d.FeatureVersion()
		vector, err := Preprocess(asOf, version, byDrive[d])
		if err != nil {
			return nil, fmt.Errorf("drive %s: %w", d.ID, err)
		}
		out = append(out, DriveFeatures{Drive: d, Vector: vector})
	}
	return out, nil
}

func compareDrives(a, b Drive) int {
	return cmp.Or(strings.Compare(a.ID, b.ID), strings.Compare(a.MediaType, b.MediaType), strings.Compare(a.BusType, b.BusType))
}

// HDDModelFeatures returns the hdd-smart-7d.v1 vector the single active HDD
// model scores: the first hard disk by ID. A device without one gets a
// no_observation vector, so a model reports unknown instead of a risk.
func HDDModelFeatures(asOf time.Time, drives []DriveFeatures) (contracts.FeatureVectorV1, error) {
	for _, d := range drives {
		if d.Vector.FeatureVersion == contracts.FeatureVersionHDDSMART7DV1 {
			return d.Vector, nil
		}
	}
	return Preprocess(asOf, contracts.FeatureVersionHDDSMART7DV1, nil)
}

// ModelInput returns the ordered values a model may read. Only a vector that
// validates and is complete qualifies.
func ModelInput(v contracts.FeatureVectorV1) ([]float64, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	if v.Status != contracts.FeatureStatusComplete {
		return nil, ErrIncompleteFeatures
	}
	values := make([]float64, len(v.Features))
	for i, f := range v.Features {
		values[i] = *f.Value
	}
	return values, nil
}
