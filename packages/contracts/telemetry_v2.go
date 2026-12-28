package contracts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"time"
	"unicode/utf8"
)

const (
	TelemetryV2Version = "device-audit.telemetry.v2"
	OpaqueIDPattern    = `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`
	// MaxErrorSummariesV1 bounds structured digest-only error summaries per sample.
	MaxErrorSummariesV1 = 32
	// MaxErrorSummaryRecordsV1 matches the per-log event collector cap.
	MaxErrorSummaryRecordsV1 = 256
)

var opaqueIDPattern = regexp.MustCompile(OpaqueIDPattern)
var sha256Pattern = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
var lowerSHA256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var errorProviderPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$`)

// MetricV2 keeps units on the wire so consumers cannot infer them from names.
type MetricV2 struct {
	Value         *float64 `json:"value"`
	Unit          string   `json:"unit"`
	MissingReason string   `json:"missing_reason,omitempty"`
}

func (m *MetricV2) UnmarshalJSON(data []byte) error {
	if err := requireJSONFieldNames(data, "value", "unit", "missing_reason"); err != nil {
		return err
	}
	var wire struct {
		Value         json.RawMessage `json:"value"`
		Unit          string          `json:"unit"`
		MissingReason string          `json:"missing_reason"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if wire.Value == nil {
		return fmt.Errorf("metric value is required")
	}
	if reason, ok := fields["missing_reason"]; ok {
		if string(reason) == "null" {
			return fmt.Errorf("missing_reason cannot be null")
		}
		if string(wire.Value) != "null" {
			return fmt.Errorf("known metric cannot include missing_reason")
		}
	}
	m.Unit, m.MissingReason = wire.Unit, wire.MissingReason
	m.Value = nil
	if string(wire.Value) != "null" {
		var value float64
		if err := json.Unmarshal(wire.Value, &value); err != nil {
			return err
		}
		m.Value = &value
	}
	return nil
}

func (m *MetricsV2) UnmarshalJSON(data []byte) error {
	if err := requireJSONFieldNames(data, metricsV2Fields...); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range metricsV2Fields {
		if value, ok := fields[name]; ok && string(value) == "null" {
			return fmt.Errorf("%s must be a metric object", name)
		}
	}
	type metricsAlias MetricsV2
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var decoded metricsAlias
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*m = MetricsV2(decoded)
	return nil
}

type MetricsV2 struct {
	CPUUtilization   *MetricV2 `json:"cpu_utilization,omitempty"`
	GPUUtilization   *MetricV2 `json:"gpu_utilization,omitempty"`
	MemoryPercent    *MetricV2 `json:"memory_percent,omitempty"`
	DiskUsedPercent  *MetricV2 `json:"disk_used_percent,omitempty"`
	BatteryPercent   *MetricV2 `json:"battery_percent,omitempty"`
	TemperatureC     *MetricV2 `json:"temperature_c,omitempty"`
	GPUTemperatureC  *MetricV2 `json:"gpu_temperature_c,omitempty"`
	NetworkLatencyMS *MetricV2 `json:"network_latency_ms,omitempty"`
	// ThermalThrottlePercent is 100 minus the lowest ACPI thermal-zone
	// passive cooling limit: the share of processor performance the firmware
	// withholds to cool down. 0 means no zone is limiting the processor.
	ThermalThrottlePercent *MetricV2 `json:"thermal_throttle_percent,omitempty"`
	// NetworkReceivedBPS and NetworkSentBPS are byte rates summed over the
	// up, hardware, non-filter interfaces.
	NetworkReceivedBPS *MetricV2 `json:"network_received_bytes_per_second,omitempty"`
	NetworkSentBPS     *MetricV2 `json:"network_sent_bytes_per_second,omitempty"`
}

// metricsV2Fields lists every MetricsV2 wire name in the fixed SensorStates
// and validation order.
var metricsV2Fields = []string{"cpu_utilization", "gpu_utilization", "memory_percent", "disk_used_percent", "battery_percent",
	"temperature_c", "gpu_temperature_c", "network_latency_ms", "thermal_throttle_percent",
	"network_received_bytes_per_second", "network_sent_bytes_per_second"}

type metricV2Field struct {
	name, unit string
	metric     *MetricV2
}

// fields returns every metric with its wire name and fixed unit, in
// metricsV2Fields order.
func (m MetricsV2) fields() []metricV2Field {
	return []metricV2Field{
		{"cpu_utilization", "percent", m.CPUUtilization}, {"gpu_utilization", "percent", m.GPUUtilization},
		{"memory_percent", "percent", m.MemoryPercent}, {"disk_used_percent", "percent", m.DiskUsedPercent},
		{"battery_percent", "percent", m.BatteryPercent}, {"temperature_c", "celsius", m.TemperatureC},
		{"gpu_temperature_c", "celsius", m.GPUTemperatureC}, {"network_latency_ms", "milliseconds", m.NetworkLatencyMS},
		{"thermal_throttle_percent", "percent", m.ThermalThrottlePercent},
		{"network_received_bytes_per_second", "bytes_per_second", m.NetworkReceivedBPS},
		{"network_sent_bytes_per_second", "bytes_per_second", m.NetworkSentBPS},
	}
}

type ComponentV2 struct {
	ID              string `json:"id"`
	Type            string `json:"type"`
	Model           string `json:"model,omitempty"`
	Manufacturer    string `json:"manufacturer,omitempty"`
	ManufactureYear int    `json:"manufacture_year,omitempty"`
	PartNumber      string `json:"part_number,omitempty"`
}

func (c *ComponentV2) UnmarshalJSON(data []byte) error {
	if err := rejectEnvelopeDuplicateKeys(data); err != nil {
		return err
	}
	if err := requireJSONFieldNames(data, "id", "type", "model", "manufacturer", "manufacture_year", "part_number"); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if model, ok := fields["model"]; ok && string(model) == "null" {
		return fmt.Errorf("component model cannot be null")
	}
	if err := validatePresentHardwareFields(fields, []string{"manufacturer", "part_number"}, []string{"manufacture_year"}); err != nil {
		return err
	}
	type componentAlias ComponentV2
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var decoded componentAlias
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*c = ComponentV2(decoded)
	return c.validateHardware()
}

func (c ComponentV2) validateHardware() error {
	if c.PartNumber != "" {
		if err := validatePartNumber(c.PartNumber); err != nil {
			return err
		}
	}
	// Earlier wire data may carry a free-form component model.
	if c.Manufacturer == "" && c.ManufactureYear == 0 && c.PartNumber == "" {
		return nil
	}
	return validateHardwareMetadata(c.Manufacturer, c.Model, "", c.ManufactureYear, 0)
}

type InventoryV2 struct {
	GroupID          string        `json:"group_id,omitempty"`
	NetworkSegmentID string        `json:"network_segment_id,omitempty"`
	Components       []ComponentV2 `json:"components"`
	Manufacturer     string        `json:"manufacturer,omitempty"`
	Model            string        `json:"model,omitempty"`
	ManufactureYear  int           `json:"manufacture_year,omitempty"`
	HardwareClass    string        `json:"hardware_class,omitempty"`
	AcquisitionYear  int           `json:"acquisition_year,omitempty"`
}

func (i InventoryV2) Validate() error {
	if i.Components == nil || len(i.Components) > 64 {
		return fmt.Errorf("components are required and limited to 64")
	}
	for _, id := range []string{i.GroupID, i.NetworkSegmentID} {
		if id != "" && !opaqueIDPattern.MatchString(id) {
			return fmt.Errorf("invalid inventory metadata ID")
		}
	}
	for _, c := range i.Components {
		if !opaqueIDPattern.MatchString(c.ID) || c.Type == "" || utf8.RuneCountInString(c.Type) > 64 || utf8.RuneCountInString(c.Model) > 128 {
			return fmt.Errorf("invalid component metadata")
		}
		if err := c.validateHardware(); err != nil {
			return err
		}
	}
	return validateHardwareMetadata(i.Manufacturer, i.Model, i.HardwareClass, i.ManufactureYear, i.AcquisitionYear)
}

func (i *InventoryV2) UnmarshalJSON(data []byte) error {
	if err := rejectEnvelopeDuplicateKeys(data); err != nil {
		return err
	}
	if err := requireJSONFieldNames(data, "group_id", "network_segment_id", "components", "manufacturer", "model",
		"manufacture_year", "hardware_class", "acquisition_year"); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range []string{"group_id", "network_segment_id"} {
		if value, ok := fields[name]; ok {
			var id string
			if string(value) == "null" || json.Unmarshal(value, &id) != nil || id == "" {
				return fmt.Errorf("%s must be a non-empty ID when present", name)
			}
		}
	}
	if err := validatePresentHardwareFields(fields, []string{"manufacturer", "model", "hardware_class"},
		[]string{"manufacture_year", "acquisition_year"}); err != nil {
		return err
	}
	type inventoryAlias InventoryV2
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var decoded inventoryAlias
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*i = InventoryV2(decoded)
	return validateHardwareMetadata(i.Manufacturer, i.Model, i.HardwareClass, i.ManufactureYear, i.AcquisitionYear)
}

type LogReferenceV2 struct {
	ReferenceID string    `json:"reference_id"`
	SHA256      string    `json:"sha256"`
	ByteSize    int64     `json:"byte_size"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

func (r *LogReferenceV2) UnmarshalJSON(data []byte) error {
	if err := requireJSONFieldNames(data, "reference_id", "sha256", "byte_size", "window_start", "window_end"); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range []string{"reference_id", "sha256", "byte_size", "window_start", "window_end"} {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("log reference %s is required and cannot be null", name)
		}
	}
	type logReferenceAlias LogReferenceV2
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var decoded logReferenceAlias
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*r = LogReferenceV2(decoded)
	return nil
}

// ErrorSummaryV1 summarizes one bounded group of Windows System/Application
// Critical/Error events without carrying raw log text. Provider is populated
// only when its publisher is registered and publisher-shaped; ProviderSHA256 is
// always present so unrecognized sources group deterministically.
type ErrorSummaryV1 struct {
	Log            string    `json:"log"`
	Provider       string    `json:"provider,omitempty"`
	ProviderSHA256 string    `json:"provider_sha256"`
	EventID        uint16    `json:"event_id"`
	Level          uint8     `json:"level"`
	RecordCount    uint32    `json:"record_count"`
	WindowStart    time.Time `json:"window_start"`
	WindowEnd      time.Time `json:"window_end"`
	DigestSHA256   string    `json:"digest_sha256"`
	MessageSHA256  string    `json:"message_sha256,omitempty"`
}

func decodeExactJSONUint(raw json.RawMessage, max uint64, name string) (uint64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > 64 || trimmed[0] < '0' || trimmed[0] > '9' {
		return 0, fmt.Errorf("error summary %s must be an integer in 0..%d", name, max)
	}
	var approx float64
	if err := json.Unmarshal(trimmed, &approx); err != nil {
		return 0, fmt.Errorf("error summary %s must be an integer: %w", name, err)
	}
	if math.IsNaN(approx) || math.IsInf(approx, 0) || approx < 0 || approx > float64(max) {
		return 0, fmt.Errorf("error summary %s must be an integer in 0..%d", name, max)
	}
	rat, ok := new(big.Rat).SetString(string(trimmed))
	if !ok || !rat.IsInt() || !rat.Num().IsUint64() {
		return 0, fmt.Errorf("error summary %s must be an integer in 0..%d", name, max)
	}
	val := rat.Num().Uint64()
	if val > max {
		return 0, fmt.Errorf("error summary %s must be an integer in 0..%d", name, max)
	}
	return val, nil
}

func (e *ErrorSummaryV1) UnmarshalJSON(data []byte) error {
	if err := requireJSONFieldNames(data, "log", "provider", "provider_sha256", "event_id", "level", "record_count", "window_start", "window_end", "digest_sha256", "message_sha256"); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range []string{"log", "provider_sha256", "event_id", "level", "record_count", "window_start", "window_end", "digest_sha256"} {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("error summary %s is required and cannot be null", name)
		}
	}
	for _, name := range []string{"provider", "message_sha256"} {
		if value, ok := fields[name]; ok {
			var text string
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, &text) != nil || text == "" {
				return fmt.Errorf("error summary %s must be a non-empty string when present", name)
			}
		}
	}
	eventID, err := decodeExactJSONUint(fields["event_id"], math.MaxUint16, "event_id")
	if err != nil {
		return err
	}
	level, err := decodeExactJSONUint(fields["level"], math.MaxUint8, "level")
	if err != nil {
		return err
	}
	recordCount, err := decodeExactJSONUint(fields["record_count"], math.MaxUint32, "record_count")
	if err != nil {
		return err
	}
	type errorSummaryWire struct {
		Log            string    `json:"log"`
		Provider       string    `json:"provider,omitempty"`
		ProviderSHA256 string    `json:"provider_sha256"`
		EventID        any       `json:"event_id"`
		Level          any       `json:"level"`
		RecordCount    any       `json:"record_count"`
		WindowStart    time.Time `json:"window_start"`
		WindowEnd      time.Time `json:"window_end"`
		DigestSHA256   string    `json:"digest_sha256"`
		MessageSHA256  string    `json:"message_sha256,omitempty"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var decoded errorSummaryWire
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*e = ErrorSummaryV1{
		Log:            decoded.Log,
		Provider:       decoded.Provider,
		ProviderSHA256: decoded.ProviderSHA256,
		EventID:        uint16(eventID),
		Level:          uint8(level),
		RecordCount:    uint32(recordCount),
		WindowStart:    decoded.WindowStart,
		WindowEnd:      decoded.WindowEnd,
		DigestSHA256:   decoded.DigestSHA256,
		MessageSHA256:  decoded.MessageSHA256,
	}
	return nil
}

func (e ErrorSummaryV1) Validate() error {
	if e.Log != "System" && e.Log != "Application" {
		return fmt.Errorf("error summary log must be System or Application")
	}
	if e.Provider != "" && !errorProviderPattern.MatchString(e.Provider) {
		return fmt.Errorf("error summary provider is invalid")
	}
	if !lowerSHA256Pattern.MatchString(e.ProviderSHA256) {
		return fmt.Errorf("error summary provider_sha256 must be lowercase hex SHA-256")
	}
	if e.Level != 1 && e.Level != 2 {
		return fmt.Errorf("error summary level must be 1 or 2")
	}
	if e.RecordCount < 1 || e.RecordCount > MaxErrorSummaryRecordsV1 {
		return fmt.Errorf("error summary record_count must be 1..%d", MaxErrorSummaryRecordsV1)
	}
	if e.WindowStart.IsZero() || e.WindowEnd.IsZero() || e.WindowEnd.Before(e.WindowStart) {
		return fmt.Errorf("error summary window is invalid")
	}
	if !lowerSHA256Pattern.MatchString(e.DigestSHA256) {
		return fmt.Errorf("error summary digest_sha256 must be lowercase hex SHA-256")
	}
	if e.MessageSHA256 != "" && !lowerSHA256Pattern.MatchString(e.MessageSHA256) {
		return fmt.Errorf("error summary message_sha256 must be lowercase hex SHA-256")
	}
	return nil
}

type TelemetryV2 struct {
	SchemaVersion string           `json:"schema_version"`
	DeviceID      string           `json:"device_id"`
	CollectedAt   time.Time        `json:"collected_at"`
	Source        string           `json:"source"`
	Metrics       MetricsV2        `json:"metrics"`
	Inventory     InventoryV2      `json:"inventory"`
	LogReferences []LogReferenceV2 `json:"log_references"`
	Startup       *StartupV1       `json:"startup,omitempty"`
	// Condition is the optional condition.v1 block. Absent means not
	// reported, never healthy.
	Condition *ConditionV1 `json:"condition,omitempty"`
	// ErrorSummaries is the optional bounded list of digest-only error
	// summaries. Absent or empty means no summaries were attached and never
	// proves error-free operation.
	ErrorSummaries []ErrorSummaryV1 `json:"error_summaries,omitempty"`
}

func (t *TelemetryV2) UnmarshalJSON(data []byte) error {
	if err := requireJSONFieldNames(data, "schema_version", "device_id", "collected_at", "source", "metrics", "inventory", "log_references", "startup", "condition", "error_summaries"); err != nil {
		return err
	}
	if err := rejectNullFields(data, "startup", "condition", "error_summaries"); err != nil {
		return err
	}
	type telemetryAlias TelemetryV2
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var decoded telemetryAlias
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*t = TelemetryV2(decoded)
	return nil
}

func (t TelemetryV2) Validate() error {
	if t.SchemaVersion != TelemetryV2Version || !opaqueIDPattern.MatchString(t.DeviceID) || t.CollectedAt.IsZero() {
		return fmt.Errorf("valid v2 schema_version, device_id and collected_at are required")
	}
	if t.Source != "fixture" && t.Source != "endpoint" {
		return fmt.Errorf("source must be fixture or endpoint")
	}
	if err := t.Inventory.Validate(); err != nil {
		return err
	}
	if t.LogReferences == nil || len(t.LogReferences) > 8 {
		return fmt.Errorf("log_references are required and limited to 8")
	}
	if t.Startup != nil {
		if err := t.Startup.Validate(t.CollectedAt); err != nil {
			return err
		}
	}
	if t.Condition != nil {
		if err := t.Condition.Validate(); err != nil {
			return err
		}
	}
	if len(t.ErrorSummaries) > MaxErrorSummariesV1 {
		return fmt.Errorf("error_summaries are limited to %d", MaxErrorSummariesV1)
	}
	for _, summary := range t.ErrorSummaries {
		if err := summary.Validate(); err != nil {
			return err
		}
	}
	known := 0
	for _, item := range t.Metrics.fields() {
		if item.metric == nil {
			continue
		}
		m := item.metric
		if m.Unit != item.unit {
			return fmt.Errorf("%s unit must be %s", item.name, item.unit)
		}
		if m.Value == nil {
			if !missingReasonV2(m.MissingReason) {
				return fmt.Errorf("%s null value requires a missing_reason", item.name)
			}
			continue
		}
		known++
		if m.MissingReason != "" {
			return fmt.Errorf("%s known value cannot have missing_reason", item.name)
		}
		v := *m.Value
		if math.IsNaN(v) || math.IsInf(v, 0) || (item.unit != "celsius" && v < 0) || (item.unit == "percent" && v > 100) {
			return fmt.Errorf("%s is outside its allowed range", item.name)
		}
	}
	if known == 0 {
		return fmt.Errorf("at least one known metric is required")
	}
	for _, ref := range t.LogReferences {
		if !opaqueIDPattern.MatchString(ref.ReferenceID) || !sha256Pattern.MatchString(ref.SHA256) || ref.ByteSize < 0 || ref.ByteSize > 10485760 || ref.WindowStart.IsZero() || ref.WindowEnd.Before(ref.WindowStart) {
			return fmt.Errorf("invalid bounded log reference")
		}
	}
	return nil
}

func missingReasonV2(reason string) bool {
	switch reason {
	case "sensor_unavailable", "not_applicable", "permission_denied", "collection_error":
		return true
	}
	return false
}

func requireJSONFieldNames(data []byte, allowed ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for name := range fields {
		found := false
		for _, candidate := range allowed {
			if name == candidate {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("unknown JSON field %q", name)
		}
	}
	return nil
}
