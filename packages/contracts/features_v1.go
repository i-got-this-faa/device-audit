package contracts

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

// CT03 #32 and #353 freeze the versioned feature sets. Training, endpoint and
// controller preprocessing must produce the same vector from the same window;
// see features-v1.md for the rules and fixtures/features for the shared vectors.
const (
	FeatureWindowV1Version = "device-audit.feature-window.v1"
	FeatureVectorV1Version = "device-audit.feature-vector.v1"
	// FeatureVersionHDDSMART7DV1 is the ML01 SMART counter set over seven UTC days.
	FeatureVersionHDDSMART7DV1 = "hdd-smart-7d.v1"
	// FeatureVersionNVMeHealth7DV1 is the NVMe log page 02h counter set over seven UTC days.
	FeatureVersionNVMeHealth7DV1 = "nvme-health-7d.v1"

	FeatureWindowDays = 7
	// MaxFeatureSamples allows one sample per minute for the whole window.
	MaxFeatureSamples = 10080
	// MaxFeatureCounter is the largest integer both JSON readers keep exactly.
	MaxFeatureCounter = 1<<53 - 1
	// FeatureTolerance bounds |go - other| <= tol + tol*|other| for each value.
	FeatureTolerance = 1e-12

	FeatureStatusComplete   = "complete"
	FeatureStatusIncomplete = "incomplete"

	FeatureMissingNoObservation     = "no_observation"
	FeatureMissingIncompleteHistory = "incomplete_history"
)

// ErrUnsupportedFeatureVersion marks a well-formed request for a feature
// version this reader does not implement. Callers must not fall back.
var ErrUnsupportedFeatureVersion = errors.New("unsupported feature version")

// FeatureSampleV1 is one counter reading for either hdd-smart-7d.v1 or
// nvme-health-7d.v1. Null means not observed. Only fields belonging to the
// enclosing FeatureWindowV1.FeatureVersion are valid on the wire.
type FeatureSampleV1 struct {
	ObservedAt string `json:"observed_at"`

	// hdd-smart-7d.v1 counters (ATA SMART 5, 9, 197).
	SMART5Raw   *int64 `json:"smart_5_raw"`
	SMART9Raw   *int64 `json:"smart_9_raw"`
	SMART197Raw *int64 `json:"smart_197_raw"`

	// nvme-health-7d.v1 counters (NVMe SMART / Health Information log page 02h).
	PercentageUsed             *int64 `json:"percentage_used"`
	AvailableSparePercent      *int64 `json:"available_spare_percent"`
	MediaErrors                *int64 `json:"media_errors"`
	UnsafeShutdowns            *int64 `json:"unsafe_shutdowns"`
	PowerOnHours               *int64 `json:"power_on_hours"`
	TemperatureC               *int64 `json:"temperature_c"`
	CriticalWarningFlags       *int64 `json:"critical_warning_flags"`
	WarningTemperatureMinutes  *int64 `json:"warning_temperature_minutes"`
	CriticalTemperatureMinutes *int64 `json:"critical_temperature_minutes"`
	ErrorLogEntries            *int64 `json:"error_log_entries"`
}

// FeatureWindowV1 is the preprocessing input. Samples may be in any order and
// may extend past the window; only samples in [start of window, as_of] count.
type FeatureWindowV1 struct {
	SchemaVersion  string            `json:"schema_version"`
	FeatureVersion string            `json:"feature_version"`
	AsOf           string            `json:"as_of"`
	Samples        []FeatureSampleV1 `json:"samples"`
}

type FeatureValueV1 struct {
	Name          string   `json:"name"`
	Value         *float64 `json:"value"`
	Unit          string   `json:"unit"`
	MissingReason string   `json:"missing_reason,omitempty"`
}

// FeatureVectorV1 is the preprocessing output in the frozen feature order.
type FeatureVectorV1 struct {
	SchemaVersion  string           `json:"schema_version"`
	FeatureVersion string           `json:"feature_version"`
	AsOf           string           `json:"as_of"`
	WindowStart    string           `json:"window_start"`
	WindowEnd      string           `json:"window_end"`
	Status         string           `json:"status"`
	Features       []FeatureValueV1 `json:"features"`
}

type featureCounter struct {
	name   string
	unit   string
	hasMax bool
	field  func(*FeatureSampleV1) **int64
}

func (c featureCounter) read(s FeatureSampleV1) *int64 { return *c.field(&s) }

// The array order is the frozen feature order: each counter yields .last then
// .delta, plus .max when hasMax is true.
var hddSMART7DCounters = []featureCounter{
	{name: "smart_5_raw", unit: "count", field: func(s *FeatureSampleV1) **int64 { return &s.SMART5Raw }},
	{name: "smart_9_raw", unit: "hours", field: func(s *FeatureSampleV1) **int64 { return &s.SMART9Raw }},
	{name: "smart_197_raw", unit: "count", field: func(s *FeatureSampleV1) **int64 { return &s.SMART197Raw }},
}

var nvmeHealth7DCounters = []featureCounter{
	{name: "percentage_used", unit: "percent", field: func(s *FeatureSampleV1) **int64 { return &s.PercentageUsed }},
	{name: "available_spare_percent", unit: "percent", field: func(s *FeatureSampleV1) **int64 { return &s.AvailableSparePercent }},
	{name: "media_errors", unit: "count", field: func(s *FeatureSampleV1) **int64 { return &s.MediaErrors }},
	{name: "unsafe_shutdowns", unit: "count", field: func(s *FeatureSampleV1) **int64 { return &s.UnsafeShutdowns }},
	{name: "power_on_hours", unit: "hours", field: func(s *FeatureSampleV1) **int64 { return &s.PowerOnHours }},
	{name: "temperature_c", unit: "celsius", hasMax: true, field: func(s *FeatureSampleV1) **int64 { return &s.TemperatureC }},
	{name: "critical_warning_flags", unit: "bitmask", field: func(s *FeatureSampleV1) **int64 { return &s.CriticalWarningFlags }},
	{name: "warning_temperature_minutes", unit: "minutes", field: func(s *FeatureSampleV1) **int64 { return &s.WarningTemperatureMinutes }},
	{name: "critical_temperature_minutes", unit: "minutes", field: func(s *FeatureSampleV1) **int64 { return &s.CriticalTemperatureMinutes }},
	{name: "error_log_entries", unit: "count", field: func(s *FeatureSampleV1) **int64 { return &s.ErrorLogEntries }},
}

func featureCountersForVersion(featureVersion string) ([]featureCounter, error) {
	switch featureVersion {
	case FeatureVersionHDDSMART7DV1:
		return hddSMART7DCounters, nil
	case FeatureVersionNVMeHealth7DV1:
		return nvmeHealth7DCounters, nil
	default:
		return nil, fmt.Errorf("%w %q", ErrUnsupportedFeatureVersion, featureVersion)
	}
}

// FeatureCountersV1 returns the raw counter names of a feature version in
// frozen order. CounterV1 and SetCounterV1 address a sample's counters by
// this index, so preprocessing code needs no per-version field list.
func FeatureCountersV1(featureVersion string) ([]string, error) {
	counters, err := featureCountersForVersion(featureVersion)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(counters))
	for i, c := range counters {
		names[i] = c.name
	}
	return names, nil
}

// CounterV1 returns counter i of featureVersion, or nil when not observed.
// It panics on an unsupported version or index, which is a programming error.
func (s FeatureSampleV1) CounterV1(featureVersion string, i int) *int64 {
	return mustFeatureCounters(featureVersion)[i].read(s)
}

// SetCounterV1 sets counter i of featureVersion. Nil marks it not observed.
func (s *FeatureSampleV1) SetCounterV1(featureVersion string, i int, v *int64) {
	*mustFeatureCounters(featureVersion)[i].field(s) = v
}

func mustFeatureCounters(featureVersion string) []featureCounter {
	counters, err := featureCountersForVersion(featureVersion)
	if err != nil {
		panic(err)
	}
	return counters
}

// FeatureNamesV1 returns the frozen names and units for a feature version.
func FeatureNamesV1(featureVersion string) (names, units []string, err error) {
	counters, err := featureCountersForVersion(featureVersion)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range counters {
		names = append(names, c.name+".last", c.name+".delta")
		units = append(units, "log1p_"+c.unit, "signed_log1p_"+c.unit)
		if c.hasMax {
			names = append(names, c.name+".max")
			units = append(units, "log1p_"+c.unit)
		}
	}
	return names, units, nil
}

type hddSampleWire struct {
	ObservedAt  string `json:"observed_at"`
	SMART5Raw   *int64 `json:"smart_5_raw"`
	SMART9Raw   *int64 `json:"smart_9_raw"`
	SMART197Raw *int64 `json:"smart_197_raw"`
}

type nvmeSampleWire struct {
	ObservedAt                 string `json:"observed_at"`
	PercentageUsed             *int64 `json:"percentage_used"`
	AvailableSparePercent      *int64 `json:"available_spare_percent"`
	MediaErrors                *int64 `json:"media_errors"`
	UnsafeShutdowns            *int64 `json:"unsafe_shutdowns"`
	PowerOnHours               *int64 `json:"power_on_hours"`
	TemperatureC               *int64 `json:"temperature_c"`
	CriticalWarningFlags       *int64 `json:"critical_warning_flags"`
	WarningTemperatureMinutes  *int64 `json:"warning_temperature_minutes"`
	CriticalTemperatureMinutes *int64 `json:"critical_temperature_minutes"`
	ErrorLogEntries            *int64 `json:"error_log_entries"`
}

func (s *FeatureSampleV1) UnmarshalJSON(data []byte) error {
	var v hddSampleWire
	if err := decodeEnvelopeJSON(data, &v, []string{"observed_at", "smart_5_raw", "smart_9_raw", "smart_197_raw"}, "smart_5_raw", "smart_9_raw", "smart_197_raw"); err != nil {
		return err
	}
	*s = FeatureSampleV1{
		ObservedAt:  v.ObservedAt,
		SMART5Raw:   v.SMART5Raw,
		SMART9Raw:   v.SMART9Raw,
		SMART197Raw: v.SMART197Raw,
	}
	return nil
}

func decodeFeatureSample(data []byte, featureVersion string) (FeatureSampleV1, error) {
	switch featureVersion {
	case FeatureVersionHDDSMART7DV1:
		var s FeatureSampleV1
		if err := s.UnmarshalJSON(data); err != nil {
			return FeatureSampleV1{}, err
		}
		return s, nil
	case FeatureVersionNVMeHealth7DV1:
		var v nvmeSampleWire
		required := []string{
			"observed_at",
			"percentage_used",
			"available_spare_percent",
			"media_errors",
			"unsafe_shutdowns",
			"power_on_hours",
			"temperature_c",
			"critical_warning_flags",
			"warning_temperature_minutes",
			"critical_temperature_minutes",
			"error_log_entries",
		}
		if err := decodeEnvelopeJSON(data, &v, required, required[1:]...); err != nil {
			return FeatureSampleV1{}, err
		}
		return FeatureSampleV1{
			ObservedAt:                 v.ObservedAt,
			PercentageUsed:             v.PercentageUsed,
			AvailableSparePercent:      v.AvailableSparePercent,
			MediaErrors:                v.MediaErrors,
			UnsafeShutdowns:            v.UnsafeShutdowns,
			PowerOnHours:               v.PowerOnHours,
			TemperatureC:               v.TemperatureC,
			CriticalWarningFlags:       v.CriticalWarningFlags,
			WarningTemperatureMinutes:  v.WarningTemperatureMinutes,
			CriticalTemperatureMinutes: v.CriticalTemperatureMinutes,
			ErrorLogEntries:            v.ErrorLogEntries,
		}, nil
	default:
		return FeatureSampleV1{}, fmt.Errorf("%w %q", ErrUnsupportedFeatureVersion, featureVersion)
	}
}

func (w FeatureWindowV1) MarshalJSON() ([]byte, error) {
	type wire struct {
		SchemaVersion  string `json:"schema_version"`
		FeatureVersion string `json:"feature_version"`
		AsOf           string `json:"as_of"`
		Samples        any    `json:"samples"`
	}
	switch w.FeatureVersion {
	case FeatureVersionNVMeHealth7DV1:
		samples := make([]nvmeSampleWire, len(w.Samples))
		for i, s := range w.Samples {
			samples[i] = nvmeSampleWire{
				ObservedAt:                 s.ObservedAt,
				PercentageUsed:             s.PercentageUsed,
				AvailableSparePercent:      s.AvailableSparePercent,
				MediaErrors:                s.MediaErrors,
				UnsafeShutdowns:            s.UnsafeShutdowns,
				PowerOnHours:               s.PowerOnHours,
				TemperatureC:               s.TemperatureC,
				CriticalWarningFlags:       s.CriticalWarningFlags,
				WarningTemperatureMinutes:  s.WarningTemperatureMinutes,
				CriticalTemperatureMinutes: s.CriticalTemperatureMinutes,
				ErrorLogEntries:            s.ErrorLogEntries,
			}
		}
		return json.Marshal(wire{
			SchemaVersion:  w.SchemaVersion,
			FeatureVersion: w.FeatureVersion,
			AsOf:           w.AsOf,
			Samples:        samples,
		})
	default:
		samples := make([]hddSampleWire, len(w.Samples))
		for i, s := range w.Samples {
			samples[i] = hddSampleWire{
				ObservedAt:  s.ObservedAt,
				SMART5Raw:   s.SMART5Raw,
				SMART9Raw:   s.SMART9Raw,
				SMART197Raw: s.SMART197Raw,
			}
		}
		return json.Marshal(wire{
			SchemaVersion:  w.SchemaVersion,
			FeatureVersion: w.FeatureVersion,
			AsOf:           w.AsOf,
			Samples:        samples,
		})
	}
}

func (w *FeatureWindowV1) UnmarshalJSON(data []byte) error {
	var raw struct {
		SchemaVersion  string            `json:"schema_version"`
		FeatureVersion string            `json:"feature_version"`
		AsOf           string            `json:"as_of"`
		Samples        []json.RawMessage `json:"samples"`
	}
	if err := decodeEnvelopeJSON(data, &raw, []string{"schema_version", "feature_version", "as_of", "samples"}); err != nil {
		return err
	}
	out := FeatureWindowV1{
		SchemaVersion:  raw.SchemaVersion,
		FeatureVersion: raw.FeatureVersion,
		AsOf:           raw.AsOf,
		Samples:        make([]FeatureSampleV1, 0, len(raw.Samples)),
	}
	if _, err := featureCountersForVersion(raw.FeatureVersion); err != nil {
		// Defer unsupported version rejection to Validate() so callers receive ErrUnsupportedFeatureVersion.
		*w = out
		return nil
	}
	if len(raw.Samples) > MaxFeatureSamples {
		return fmt.Errorf("samples are required and limited to %d", MaxFeatureSamples)
	}
	for _, sampleBytes := range raw.Samples {
		sample, err := decodeFeatureSample(sampleBytes, raw.FeatureVersion)
		if err != nil {
			return err
		}
		out.Samples = append(out.Samples, sample)
	}
	*w = out
	return nil
}

func (f *FeatureValueV1) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	required := []string{"name", "value", "unit"}
	if reason, ok := fields["missing_reason"]; ok {
		// Present means non-empty; "" must not read as an absent reason.
		if string(reason) == `""` {
			return fmt.Errorf("missing_reason cannot be empty")
		}
		required = append(required, "missing_reason")
	}
	type wire FeatureValueV1
	var v wire
	if err := decodeEnvelopeJSON(data, &v, required, "value"); err != nil {
		return err
	}
	*f = FeatureValueV1(v)
	return nil
}

func (v *FeatureVectorV1) UnmarshalJSON(data []byte) error {
	type wire FeatureVectorV1
	var w wire
	if err := decodeEnvelopeJSON(data, &w, []string{"schema_version", "feature_version", "as_of", "window_start", "window_end", "status", "features"}); err != nil {
		return err
	}
	*v = FeatureVectorV1(w)
	return nil
}

func (w FeatureWindowV1) Validate() error {
	if w.SchemaVersion != FeatureWindowV1Version {
		return fmt.Errorf("unsupported feature window schema %q", w.SchemaVersion)
	}
	counters, err := featureCountersForVersion(w.FeatureVersion)
	if err != nil {
		return err
	}
	if _, err := parseEnvelopeTime(w.AsOf); err != nil {
		return fmt.Errorf("as_of: %w", err)
	}
	if w.Samples == nil || len(w.Samples) > MaxFeatureSamples {
		return fmt.Errorf("samples are required and limited to %d", MaxFeatureSamples)
	}
	seen := make(map[string]bool, len(w.Samples))
	for _, s := range w.Samples {
		if _, err := parseEnvelopeTime(s.ObservedAt); err != nil {
			return fmt.Errorf("observed_at: %w", err)
		}
		// The timestamp format is fixed, so equal instants have equal spelling.
		if seen[s.ObservedAt] {
			return fmt.Errorf("duplicate sample at %s", s.ObservedAt)
		}
		seen[s.ObservedAt] = true
		for _, c := range counters {
			if v := c.read(s); v != nil && (*v < 0 || *v > MaxFeatureCounter) {
				return fmt.Errorf("%s outside 0..%d", c.name, int64(MaxFeatureCounter))
			}
		}
		// A sample carries only its own version's counters, as on the wire.
		var own FeatureSampleV1
		for _, c := range counters {
			*c.field(&own) = c.read(s)
		}
		own.ObservedAt = s.ObservedAt
		if own != s {
			return fmt.Errorf("sample at %s carries counters outside %s", s.ObservedAt, w.FeatureVersion)
		}
	}
	return nil
}

// Features runs the frozen preprocessing. It never fills a missing counter.
func (w FeatureWindowV1) Features() (FeatureVectorV1, error) {
	if err := w.Validate(); err != nil {
		return FeatureVectorV1{}, err
	}
	counters, err := featureCountersForVersion(w.FeatureVersion)
	if err != nil {
		return FeatureVectorV1{}, err
	}
	asOf, _ := parseEnvelopeTime(w.AsOf)
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	start := end.AddDate(0, 0, -(FeatureWindowDays - 1))

	type reading struct {
		at    time.Time
		value int64
		ok    bool
	}
	daily := make([][FeatureWindowDays]reading, len(counters))
	for _, s := range w.Samples {
		at, _ := parseEnvelopeTime(s.ObservedAt)
		if at.Before(start) || at.After(asOf) {
			continue
		}
		day := int(at.Sub(start) / (24 * time.Hour))
		for i, c := range counters {
			// The latest non-null reading of each UTC day is that day's value.
			if v := c.read(s); v != nil && (!daily[i][day].ok || at.After(daily[i][day].at)) {
				daily[i][day] = reading{at, *v, true}
			}
		}
	}

	vector := FeatureVectorV1{
		SchemaVersion:  FeatureVectorV1Version,
		FeatureVersion: w.FeatureVersion,
		AsOf:           w.AsOf,
		WindowStart:    start.Format(time.DateOnly),
		WindowEnd:      end.Format(time.DateOnly),
		Status:         FeatureStatusComplete,
	}
	for i, c := range counters {
		observed := 0
		for _, r := range daily[i] {
			if r.ok {
				observed++
			}
		}
		last := FeatureValueV1{Name: c.name + ".last", Unit: "log1p_" + c.unit}
		delta := FeatureValueV1{Name: c.name + ".delta", Unit: "signed_log1p_" + c.unit}
		var peak FeatureValueV1
		if c.hasMax {
			peak = FeatureValueV1{Name: c.name + ".max", Unit: "log1p_" + c.unit}
		}
		switch observed {
		case FeatureWindowDays:
			first, final := daily[i][0].value, daily[i][FeatureWindowDays-1].value
			lastValue, deltaValue := math.Log1p(float64(final)), signedLog1p(final-first)
			last.Value, delta.Value = &lastValue, &deltaValue
			if c.hasMax {
				maxDay := daily[i][0].value
				for d := 1; d < FeatureWindowDays; d++ {
					if daily[i][d].value > maxDay {
						maxDay = daily[i][d].value
					}
				}
				peakValue := math.Log1p(float64(maxDay))
				peak.Value = &peakValue
			}
		case 0:
			last.MissingReason, delta.MissingReason = FeatureMissingNoObservation, FeatureMissingNoObservation
			if c.hasMax {
				peak.MissingReason = FeatureMissingNoObservation
			}
		default:
			last.MissingReason, delta.MissingReason = FeatureMissingIncompleteHistory, FeatureMissingIncompleteHistory
			if c.hasMax {
				peak.MissingReason = FeatureMissingIncompleteHistory
			}
		}
		if last.Value == nil {
			vector.Status = FeatureStatusIncomplete
		}
		vector.Features = append(vector.Features, last, delta)
		if c.hasMax {
			vector.Features = append(vector.Features, peak)
		}
	}
	return vector, nil
}

// signedLog1p keeps the sign of a counter change; inputs stay within 2^53.
func signedLog1p(x int64) float64 {
	if x < 0 {
		return -math.Log1p(float64(-x))
	}
	return math.Log1p(float64(x))
}

func (v FeatureVectorV1) Validate() error {
	if v.SchemaVersion != FeatureVectorV1Version {
		return fmt.Errorf("unsupported feature vector schema %q", v.SchemaVersion)
	}
	counters, err := featureCountersForVersion(v.FeatureVersion)
	if err != nil {
		return err
	}
	names, units, err := FeatureNamesV1(v.FeatureVersion)
	if err != nil {
		return err
	}
	asOf, err := parseEnvelopeTime(v.AsOf)
	if err != nil {
		return fmt.Errorf("as_of: %w", err)
	}
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	if v.WindowEnd != end.Format(time.DateOnly) || v.WindowStart != end.AddDate(0, 0, -(FeatureWindowDays-1)).Format(time.DateOnly) {
		return fmt.Errorf("window does not end on the as_of UTC day")
	}
	if len(v.Features) != len(names) {
		return fmt.Errorf("feature count %d, want %d", len(v.Features), len(names))
	}
	complete := true
	idx := 0
	for _, c := range counters {
		groupSize := 2
		if c.hasMax {
			groupSize = 3
		}
		for g := 0; g < groupSize; g++ {
			f := v.Features[idx+g]
			if f.Name != names[idx+g] || f.Unit != units[idx+g] {
				return fmt.Errorf("feature %d is %s/%s, want %s/%s", idx+g, f.Name, f.Unit, names[idx+g], units[idx+g])
			}
			if f.Value == nil {
				complete = false
				if f.MissingReason != FeatureMissingNoObservation && f.MissingReason != FeatureMissingIncompleteHistory {
					return fmt.Errorf("%s: null value needs a missing reason", f.Name)
				}
			} else if f.MissingReason != "" || math.IsNaN(*f.Value) || math.IsInf(*f.Value, 0) {
				return fmt.Errorf("%s: known value must be finite without a missing reason", f.Name)
			}
			// .last (g==0) and .max (g==2) are log1p of non-negative counters.
			if (g == 0 || g == 2) && f.Value != nil && *f.Value < 0 {
				return fmt.Errorf("%s cannot be negative", f.Name)
			}
			// Every feature derived from the same counter shares missing state.
			if g > 0 {
				base := v.Features[idx]
				if (f.Value == nil) != (base.Value == nil) || f.MissingReason != base.MissingReason {
					return fmt.Errorf("%s and %s disagree on missing state", base.Name, f.Name)
				}
			}
		}
		if c.hasMax {
			lastVal := v.Features[idx].Value
			maxVal := v.Features[idx+2].Value
			if lastVal != nil && maxVal != nil && *maxVal+FeatureTolerance < *lastVal {
				return fmt.Errorf("%s cannot be less than %s", v.Features[idx+2].Name, v.Features[idx].Name)
			}
		}
		idx += groupSize
	}
	if (v.Status == FeatureStatusComplete) != complete || (v.Status != FeatureStatusComplete && v.Status != FeatureStatusIncomplete) {
		return fmt.Errorf("status %q does not match the feature values", v.Status)
	}
	return nil
}
