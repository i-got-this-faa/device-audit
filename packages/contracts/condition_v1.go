package contracts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// ConditionComponentID returns the part-catalogue inventory ID for a
// condition drive or battery: disk-N is storage:disk-N and battery-N is
// battery:N. The base inventory keeps the condition IDs, so a reader matches
// either. Any other ID is returned unchanged.
func ConditionComponentID(id string) string {
	if strings.HasPrefix(id, "disk-") {
		return "storage:" + id
	}
	if n, ok := strings.CutPrefix(id, "battery-"); ok {
		return "battery:" + n
	}
	return id
}

// ConditionV1Version names the component-condition block that telemetry v2
// may carry. The block is optional: a sample without it says nothing about
// component condition, and a reader must not infer healthy hardware.
const ConditionV1Version = "device-audit.condition.v1"

// Bounds on one condition block.
const (
	MaxConditionBatteriesV1 = 4
	MaxConditionStorageV1   = 16
)

// Storage media and bus types. Unknown is explicit, never a default guess.
var (
	storageMediaTypesV1 = map[string]bool{"ssd": true, "hdd": true, "unknown": true}
	storageBusTypesV1   = map[string]bool{"nvme": true, "sata": true, "sas": true, "usb": true, "other": true, "unknown": true}
)

// ConditionV1 reports the condition counters an endpoint read from its own
// batteries and storage devices. Each counter is a MetricV2 with a fixed unit;
// an unreadable counter is null with its missing reason.
type ConditionV1 struct {
	SchemaVersion string               `json:"schema_version"`
	Batteries     []BatteryConditionV1 `json:"batteries"`
	Storage       []StorageConditionV1 `json:"storage"`
	// Memory is the optional OS-reported memory error block. Absent means
	// not reported, never error-free.
	Memory *MemoryConditionV1 `json:"memory,omitempty"`
}

// Memory error window bounds, in hours.
const (
	MinMemoryErrorWindowHoursV1 = 1
	MaxMemoryErrorWindowHoursV1 = 90 * 24
)

// MemoryConditionV1 counts the memory errors the operating system recorded in
// the window_hours before collection. On Windows the source is the System
// log: WHEA-Logger event 47 (corrected memory error) and event 46 (fatal
// memory error). An event log that rolled over makes both counts lower
// bounds, never proof of fewer errors.
type MemoryConditionV1 struct {
	WindowHours       int       `json:"window_hours"`
	CorrectedErrors   *MetricV2 `json:"corrected_errors,omitempty"`
	UncorrectedErrors *MetricV2 `json:"uncorrected_errors,omitempty"`
}

// BatteryConditionV1 is one system battery. Health is derived by readers as
// full_charge_capacity / design_capacity; it is not sent, so it cannot disagree
// with the capacities it comes from.
type BatteryConditionV1 struct {
	ID                 string    `json:"id"`
	DesignCapacity     *MetricV2 `json:"design_capacity_mwh,omitempty"`
	FullChargeCapacity *MetricV2 `json:"full_charge_capacity_mwh,omitempty"`
	CycleCount         *MetricV2 `json:"cycle_count,omitempty"`
}

// StorageConditionV1 is one physical storage device. SMART attribute numbers
// are named in the field comments; NVMe values come from the SMART / Health
// Information log page (02h).
type StorageConditionV1 struct {
	ID        string `json:"id"`
	MediaType string `json:"media_type"`
	BusType   string `json:"bus_type"`
	// FailurePredicted is the drive's own failure prediction from
	// IOCTL_STORAGE_PREDICT_FAILURE (SATA/ATA and other buses): 1 predicted, 0 not.
	// NVMe drives report CriticalWarningFlags from SMART / Health log page 02h.
	FailurePredicted *MetricV2 `json:"failure_predicted,omitempty"`
	// CriticalWarningFlags is NVMe log page 02h byte 0 bitmask (0..255).
	CriticalWarningFlags *MetricV2 `json:"critical_warning_flags,omitempty"`
	// PowerOnHours is ATA SMART 9 raw or NVMe Power On Hours.
	PowerOnHours *MetricV2 `json:"power_on_hours,omitempty"`
	// ReallocatedSectors is ATA SMART 5 raw.
	ReallocatedSectors *MetricV2 `json:"reallocated_sectors,omitempty"`
	// PendingSectors is ATA SMART 197 raw.
	PendingSectors *MetricV2 `json:"pending_sectors,omitempty"`
	// UncorrectableSectors is ATA SMART 198 raw.
	UncorrectableSectors *MetricV2 `json:"uncorrectable_sectors,omitempty"`
	// PercentageUsed is NVMe Percentage Used: share of rated endurance consumed. It may exceed 100.
	PercentageUsed *MetricV2 `json:"percentage_used,omitempty"`
	// AvailableSpare and AvailableSpareThreshold are the NVMe spare-capacity percentages.
	AvailableSpare          *MetricV2 `json:"available_spare_percent,omitempty"`
	AvailableSpareThreshold *MetricV2 `json:"available_spare_threshold_percent,omitempty"`
	// MediaErrors is NVMe Media and Data Integrity Errors.
	MediaErrors *MetricV2 `json:"media_errors,omitempty"`
	// ErrorLogEntries is NVMe Number of Error Information Log Entries (log page 02h bytes 176..191).
	ErrorLogEntries *MetricV2 `json:"error_log_entries,omitempty"`
	// UnsafeShutdowns is NVMe Unsafe Shutdowns or ATA SMART 192 raw.
	UnsafeShutdowns *MetricV2 `json:"unsafe_shutdowns,omitempty"`
	TemperatureC    *MetricV2 `json:"temperature_c,omitempty"`
	// WarningTemperatureMinutes is NVMe Warning Composite Temperature Time (log page 02h bytes 192..195).
	WarningTemperatureMinutes *MetricV2 `json:"warning_temperature_minutes,omitempty"`
	// CriticalTemperatureMinutes is NVMe Critical Composite Temperature Time (log page 02h bytes 196..199).
	CriticalTemperatureMinutes *MetricV2 `json:"critical_temperature_minutes,omitempty"`
}

type conditionMetric struct {
	name, unit string
	metric     *MetricV2
	min, max   float64
	integer    bool
}

func (b BatteryConditionV1) metrics() []conditionMetric {
	return []conditionMetric{
		{"design_capacity_mwh", "milliwatt_hours", b.DesignCapacity, 0, 1e7, false},
		{"full_charge_capacity_mwh", "milliwatt_hours", b.FullChargeCapacity, 0, 1e7, false},
		{"cycle_count", "count", b.CycleCount, 0, 1e6, true},
	}
}

func (s StorageConditionV1) metrics() []conditionMetric {
	return []conditionMetric{
		{"failure_predicted", "flag", s.FailurePredicted, 0, 1, true},
		{"critical_warning_flags", "bitmask", s.CriticalWarningFlags, 0, 255, true},
		{"power_on_hours", "hours", s.PowerOnHours, 0, 1e7, true},
		{"reallocated_sectors", "count", s.ReallocatedSectors, 0, 1e12, true},
		{"pending_sectors", "count", s.PendingSectors, 0, 1e12, true},
		{"uncorrectable_sectors", "count", s.UncorrectableSectors, 0, 1e12, true},
		{"percentage_used", "percent", s.PercentageUsed, 0, 255, true},
		{"available_spare_percent", "percent", s.AvailableSpare, 0, 100, true},
		{"available_spare_threshold_percent", "percent", s.AvailableSpareThreshold, 0, 100, true},
		{"media_errors", "count", s.MediaErrors, 0, 1e15, true},
		{"error_log_entries", "count", s.ErrorLogEntries, 0, 1e15, true},
		{"unsafe_shutdowns", "count", s.UnsafeShutdowns, 0, 1e12, true},
		{"temperature_c", "celsius", s.TemperatureC, -40, 150, false},
		{"warning_temperature_minutes", "minutes", s.WarningTemperatureMinutes, 0, math.MaxUint32, true},
		{"critical_temperature_minutes", "minutes", s.CriticalTemperatureMinutes, 0, math.MaxUint32, true},
	}
}

func (m MemoryConditionV1) metrics() []conditionMetric {
	return []conditionMetric{
		{"corrected_errors", "count", m.CorrectedErrors, 0, 1e9, true},
		{"uncorrected_errors", "count", m.UncorrectedErrors, 0, 1e9, true},
	}
}

// Validate checks bounds, IDs, units and nullable counters.
func (c ConditionV1) Validate() error {
	if c.SchemaVersion != ConditionV1Version {
		return fmt.Errorf("condition schema_version must be %s", ConditionV1Version)
	}
	if c.Batteries == nil || len(c.Batteries) > MaxConditionBatteriesV1 {
		return fmt.Errorf("condition batteries are required and limited to %d", MaxConditionBatteriesV1)
	}
	if c.Storage == nil || len(c.Storage) > MaxConditionStorageV1 {
		return fmt.Errorf("condition storage is required and limited to %d", MaxConditionStorageV1)
	}
	seen := map[string]bool{}
	for _, b := range c.Batteries {
		if !opaqueIDPattern.MatchString(b.ID) || seen["battery:"+b.ID] {
			return fmt.Errorf("battery condition needs a unique opaque id")
		}
		seen["battery:"+b.ID] = true
		if err := validateConditionMetrics("battery", b.metrics()); err != nil {
			return err
		}
	}
	for _, s := range c.Storage {
		if !opaqueIDPattern.MatchString(s.ID) || seen["storage:"+s.ID] {
			return fmt.Errorf("storage condition needs a unique opaque id")
		}
		seen["storage:"+s.ID] = true
		if !storageMediaTypesV1[s.MediaType] || !storageBusTypesV1[s.BusType] {
			return fmt.Errorf("storage %s has an unknown media_type or bus_type", s.ID)
		}
		if err := s.validateBusFields(); err != nil {
			return err
		}
		if err := validateConditionMetrics("storage", s.metrics()); err != nil {
			return err
		}
	}
	if m := c.Memory; m != nil {
		if m.WindowHours < MinMemoryErrorWindowHoursV1 || m.WindowHours > MaxMemoryErrorWindowHoursV1 {
			return fmt.Errorf("memory window_hours must be from %d to %d", MinMemoryErrorWindowHoursV1, MaxMemoryErrorWindowHoursV1)
		}
		if m.CorrectedErrors == nil && m.UncorrectedErrors == nil {
			return fmt.Errorf("memory condition needs at least one error counter")
		}
		if err := validateConditionMetrics("memory", m.metrics()); err != nil {
			return err
		}
	}
	return nil
}

func (s StorageConditionV1) validateBusFields() error {
	if s.BusType == "nvme" {
		if s.FailurePredicted != nil || s.ReallocatedSectors != nil || s.PendingSectors != nil || s.UncorrectableSectors != nil {
			return fmt.Errorf("storage %s: nvme drive cannot report failure_predicted or ATA SMART sector counters", s.ID)
		}
		return nil
	}
	if s.CriticalWarningFlags != nil || s.PercentageUsed != nil || s.AvailableSpare != nil ||
		s.AvailableSpareThreshold != nil || s.MediaErrors != nil || s.ErrorLogEntries != nil ||
		s.WarningTemperatureMinutes != nil || s.CriticalTemperatureMinutes != nil {
		return fmt.Errorf("storage %s: non-nvme drive cannot report NVMe health log counters", s.ID)
	}
	return nil
}

func validateConditionMetrics(kind string, metrics []conditionMetric) error {
	for _, item := range metrics {
		m := item.metric
		if m == nil {
			continue
		}
		if m.Unit != item.unit {
			return fmt.Errorf("%s %s unit must be %s", kind, item.name, item.unit)
		}
		if m.Value == nil {
			if !missingReasonV2(m.MissingReason) {
				return fmt.Errorf("%s %s null value requires a missing_reason", kind, item.name)
			}
			continue
		}
		if m.MissingReason != "" {
			return fmt.Errorf("%s %s known value cannot have missing_reason", kind, item.name)
		}
		v := *m.Value
		if math.IsNaN(v) || math.IsInf(v, 0) || v < item.min || v > item.max || (item.integer && v != math.Trunc(v)) {
			return fmt.Errorf("%s %s is outside its allowed range", kind, item.name)
		}
	}
	return nil
}

func (c *ConditionV1) UnmarshalJSON(data []byte) error {
	if err := requireJSONFieldNames(data, "schema_version", "batteries", "storage", "memory"); err != nil {
		return err
	}
	if err := rejectNullFields(data, "memory"); err != nil {
		return err
	}
	type alias ConditionV1
	return decodeStrict(data, (*alias)(c))
}

func (m *MemoryConditionV1) UnmarshalJSON(data []byte) error {
	if err := requireJSONFieldNames(data, "window_hours", "corrected_errors", "uncorrected_errors"); err != nil {
		return err
	}
	if err := rejectNullFields(data, "window_hours", "corrected_errors", "uncorrected_errors"); err != nil {
		return err
	}
	type alias MemoryConditionV1
	return decodeStrict(data, (*alias)(m))
}

func (b *BatteryConditionV1) UnmarshalJSON(data []byte) error {
	if err := requireJSONFieldNames(data, "id", "design_capacity_mwh", "full_charge_capacity_mwh", "cycle_count"); err != nil {
		return err
	}
	if err := rejectNullFields(data, "design_capacity_mwh", "full_charge_capacity_mwh", "cycle_count"); err != nil {
		return err
	}
	type alias BatteryConditionV1
	return decodeStrict(data, (*alias)(b))
}

var storageConditionFieldsV1 = []string{"failure_predicted", "critical_warning_flags", "power_on_hours", "reallocated_sectors", "pending_sectors",
	"uncorrectable_sectors", "percentage_used", "available_spare_percent", "available_spare_threshold_percent",
	"media_errors", "error_log_entries", "unsafe_shutdowns", "temperature_c", "warning_temperature_minutes", "critical_temperature_minutes"}

func (s *StorageConditionV1) UnmarshalJSON(data []byte) error {
	if err := requireJSONFieldNames(data, append([]string{"id", "media_type", "bus_type"}, storageConditionFieldsV1...)...); err != nil {
		return err
	}
	if err := rejectNullFields(data, storageConditionFieldsV1...); err != nil {
		return err
	}
	type alias StorageConditionV1
	return decodeStrict(data, (*alias)(s))
}

func rejectNullFields(data []byte, names ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range names {
		if value, ok := fields[name]; ok && string(bytes.TrimSpace(value)) == "null" {
			return fmt.Errorf("%s cannot be null", name)
		}
	}
	return nil
}

func decodeStrict(data []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(out)
}

// BatteryHealthPercent derives full-charge capacity as a percentage of design
// capacity. It returns false when either capacity is unknown or design is zero.
func (b BatteryConditionV1) BatteryHealthPercent() (float64, bool) {
	if b.DesignCapacity == nil || b.FullChargeCapacity == nil || b.DesignCapacity.Value == nil || b.FullChargeCapacity.Value == nil || *b.DesignCapacity.Value <= 0 {
		return 0, false
	}
	return 100 * *b.FullChargeCapacity.Value / *b.DesignCapacity.Value, true
}
