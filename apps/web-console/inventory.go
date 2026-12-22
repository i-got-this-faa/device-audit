package webconsole

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/version"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

// DeviceInventoryReader optionally supplies the latest durable component
// inventory revision recorded for an enrolled device via the inventory API.
type DeviceInventoryReader interface {
	LatestDeviceInventory(ctx context.Context, deviceID string) (contracts.InventoryRecordV1, bool, error)
	// LatestDeviceInventories may return InventoryLookupErrors with the
	// records it could read; any other error fails the whole batch.
	LatestDeviceInventories(ctx context.Context, deviceIDs []string) (map[string]contracts.InventoryRecordV1, error)
}

// InventoryLookupErrors names devices whose stored inventory could not be
// decoded or validated. The rest of the batch was read normally.
type InventoryLookupErrors map[string]error

func (e InventoryLookupErrors) Error() string {
	return "stored inventory unreadable for " + strconv.Itoa(len(e)) + " device(s)"
}

// DeviceHardwareFilter narrows a device list to devices whose latest durable
// inventory revision matches the selected manufacturer and optional model.
type DeviceHardwareFilter struct {
	Manufacturer string
	Model        string
}

func (f DeviceHardwareFilter) Active() bool {
	return f.Manufacturer != "" || f.Model != ""
}

// DeviceFilterReader optionally filters device state pages by latest hardware
// inventory metadata in durable storage so keyset pagination stays exact.
type DeviceFilterReader interface {
	FilteredDeviceStates(ctx context.Context, filter DeviceHardwareFilter, after string, limit int) (contracts.DeviceStatePageV1, error)
}

// InventoryComponentRow summarizes one recorded hardware component and whether model metadata is missing.
type InventoryComponentRow struct {
	ID           string `json:"id"`
	Type         string `json:"type"`
	Model        string `json:"model,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	PartNumber   string `json:"part_number,omitempty"`
	MissingModel bool   `json:"missing_model"`
	// PriceReason is empty when Manufacturer and PartNumber (falling back to
	// Model) can prefill a public part-price lookup, or a pricing.PartReason*
	// code explaining why not.
	PriceReason string `json:"price_reason,omitempty"`
}

// TypeShown reports whether the component type adds information beyond an ID
// that already names it, as in storage:disk-0.
func (c InventoryComponentRow) TypeShown() bool {
	return c.Type != "" && !strings.Contains(strings.ToLower(c.ID), strings.ToLower(c.Type))
}

var (
	ErrDeviceNotFound     = errors.New("enrolled device not found")
	ErrDeviceQueryInvalid = errors.New("invalid enrolled device query")
)

// DeviceReader reads enrolled devices and their latest durable samples.
// It returns ErrDeviceNotFound for an unknown device and ErrDeviceQueryInvalid
// for a malformed device ID, window or cursor; any other error is a read failure.
type DeviceReader interface {
	DeviceStates(ctx context.Context, after string, limit int) (contracts.DeviceStatePageV1, error)
	DeviceState(ctx context.Context, deviceID string) (contracts.DeviceStateV1, error)
	// TelemetryHistory pages one device's samples with from <= collected_at < to.
	// after is the previous page's opaque cursor, or empty for the first page.
	TelemetryHistory(ctx context.Context, deviceID string, from, to time.Time, after string, limit int) (contracts.TelemetryHistoryV1, error)
}

// Freshness classifies a device by the observation time of its latest sample.
type Freshness string

const (
	FreshnessCurrent  Freshness = "current"
	FreshnessStale    Freshness = "stale"
	FreshnessOffline  Freshness = "offline"
	FreshnessNoSample Freshness = "no-sample"
)

// Provisional console thresholds. Endpoints emit every 60 s by default and
// back off delivery retries up to 60 s, so three minutes covers one missed
// emit plus a full retry. The controller does not know each endpoint's
// configured cadence; these are display policy, not a liveness guarantee.
const (
	StaleAfter   = 3 * time.Minute
	OfflineAfter = 15 * time.Minute
)

// ClassifyFreshness uses the sample's observed (collected) time, not its
// receipt time: a drained backlog must not make an old observation current.
// Each threshold is exclusive of current: an age equal to it is already late.
func ClassifyFreshness(latest *contracts.LatestSampleV1, now time.Time) Freshness {
	if latest == nil {
		return FreshnessNoSample
	}
	switch age := now.Sub(latest.CollectedAt); {
	case age >= OfflineAfter:
		return FreshnessOffline
	case age >= StaleAfter:
		return FreshnessStale
	default:
		return FreshnessCurrent
	}
}

var freshnessLabels = map[Freshness]string{
	FreshnessCurrent: "Current", FreshnessStale: "Stale", FreshnessOffline: "Offline", FreshnessNoSample: "No sample",
}

type InventoryRow struct {
	ID, URL string
	// Name is the device's memorable name, empty for a device without one.
	Name                        string
	Freshness                   Freshness
	FreshnessLabel, Age         string
	Source                      string
	FixtureSource               bool
	ObservedAt, ReceivedAt      string
	EnrolledAt, RevokedAt       string
	SigningKeyID, RequestSHA256 string
	// AgentVersion is empty for an agent too old to report one. AgentOutdated
	// means it is an earlier release than ControllerVersion.
	AgentVersion, ControllerVersion string
	AgentOutdated                   bool
	Sequence, LastSequence          uint64
	HasSample                       bool
	Sensors                         []Sensor
	Measured                        string
	InventoryAware                  bool
	InventoryError                  bool
	HasInventory                    bool
	GroupID                         string
	NetworkSegmentID                string
	InventoryRevision               uint64
	InventoryObservedAt             string
	Components                      []InventoryComponentRow
	MissingModelCount               int
	Manufacturer                    string
	HardwareModel                   string
	ManufactureYear                 int
	HardwareClass                   string
	InsightsURL                     string
	FleetDeviceURL                  string
	FleetGroupURL                   string
	FleetSegmentURL                 string
	// Condition is the server's condition-rules.v1 summary of the latest
	// sample: active signals, battery health, SSD wear, memory error counts
	// and per-subsystem grades.
	Condition *ConditionSummary `json:",omitempty"`
}

// InventoryView is the enrolled-device presentation. State is one of ready,
// empty, not-configured, not-found, invalid or error.
type InventoryView struct {
	State                    string
	EvaluatedAt              string
	StaleAfter, OfflineAfter string
	Rows                     []InventoryRow
	Detail                   *InventoryRow
	IsDetail                 bool
	NextURL                  string
	Paged                    bool
	FilterManufacturer       string `json:",omitempty"`
	FilterModel              string `json:",omitempty"`
}

// EnrolledDevices renders one page of the durable inventory, or one device
// when deviceID is set. A nil reader means no deployment is configured. A read
// failure returns the error for logging and a view with no measurements.
func EnrolledDevices(ctx context.Context, reader DeviceReader, query url.Values, deviceID string, now time.Time) (*InventoryView, int, error) {
	view := &InventoryView{EvaluatedAt: utc(now), IsDetail: deviceID != "",
		StaleAfter: humanAge(StaleAfter), OfflineAfter: humanAge(OfflineAfter)}
	allowed := map[string]bool{
		"after":        !view.IsDetail,
		"manufacturer": !view.IsDetail,
		"model":        !view.IsDetail,
	}
	for key, values := range query {
		if !allowed[key] || len(values) != 1 || values[0] == "" {
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
	}
	filter := DeviceHardwareFilter{
		Manufacturer: query.Get("manufacturer"),
		Model:        query.Get("model"),
	}
	if filter.Active() {
		if err := (contracts.ReliabilityFiltersV1{Manufacturer: filter.Manufacturer, Model: filter.Model}).Validate(); err != nil {
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
		view.FilterManufacturer = filter.Manufacturer
		view.FilterModel = filter.Model
	}
	if reader == nil {
		view.State = "not-configured"
		return view, http.StatusOK, nil
	}
	var err, inventoryErr error
	if view.IsDetail {
		var state contracts.DeviceStateV1
		if state, err = reader.DeviceState(ctx, deviceID); err == nil {
			row := inventoryRow(state, now)
			summary := SummarizeCondition(state.Latest)
			row.Condition = &summary
			row.FleetDeviceURL = "/console/fleet?scope=device&device_id=" + url.QueryEscape(state.DeviceID)
			if invReader, ok := reader.(DeviceInventoryReader); ok {
				rev, found, invErr := invReader.LatestDeviceInventory(ctx, state.DeviceID)
				row.InventoryAware = true
				if invErr != nil {
					row.InventoryError = true
					inventoryErr = invErr
					found = false
				}
				if found {
					row.HasInventory = true
					row.InventoryRevision = rev.Revision
					row.InventoryObservedAt = utc(rev.ObservedAt)
					row.GroupID = rev.Inventory.GroupID
					row.NetworkSegmentID = rev.Inventory.NetworkSegmentID
					row.Manufacturer, row.HardwareModel = rev.Inventory.Manufacturer, rev.Inventory.Model
					row.ManufactureYear, row.HardwareClass = rev.Inventory.ManufactureYear, rev.Inventory.HardwareClass
					if row.Manufacturer != "" {
						insights := url.Values{"manufacturer": {row.Manufacturer}, "group_by": {InsightsGroupModel}}
						if row.HardwareModel != "" {
							insights.Set("model", row.HardwareModel)
							insights.Set("group_by", InsightsGroupModelYear)
						}
						row.InsightsURL = "/console/insights?" + insights.Encode()
					}
					if row.GroupID != "" {
						row.FleetGroupURL = "/console/fleet?scope=group&group_id=" + url.QueryEscape(row.GroupID)
					}
					if row.NetworkSegmentID != "" {
						row.FleetSegmentURL = "/console/fleet?scope=network_segment&network_segment_id=" + url.QueryEscape(row.NetworkSegmentID)
					}
					for _, comp := range rev.Inventory.Components {
						missing := strings.TrimSpace(comp.Model) == ""
						if missing {
							row.MissingModelCount++
						}
						row.Components = append(row.Components, InventoryComponentRow{
							ID:           comp.ID,
							Type:         comp.Type,
							Model:        comp.Model,
							Manufacturer: comp.Manufacturer,
							PartNumber:   comp.PartNumber,
							MissingModel: missing,
							PriceReason:  priceReason(comp.Manufacturer, comp.PartNumber, comp.Model),
						})
					}
				}
			}
			view.Detail, view.State = &row, "ready"
			// A failed inventory read is logged by the caller but does not
			// discard the detail row.
			return view, http.StatusOK, inventoryErr
		}
	} else {
		var page contracts.DeviceStatePageV1
		after := query.Get("after")
		if filter.Active() {
			filterReader, ok := reader.(DeviceFilterReader)
			if !ok {
				err = errors.New("device hardware filter is not supported by this reader")
			} else {
				page, err = filterReader.FilteredDeviceStates(ctx, filter, after, contracts.DeviceStatePageDefaultV1)
			}
		} else {
			page, err = reader.DeviceStates(ctx, after, contracts.DeviceStatePageDefaultV1)
		}
		if err == nil {
			invReader, hasInvReader := reader.(DeviceInventoryReader)
			var inventories map[string]contracts.InventoryRecordV1
			if hasInvReader && len(page.Devices) > 0 {
				ids := make([]string, len(page.Devices))
				for i, state := range page.Devices {
					ids[i] = state.DeviceID
				}
				inventories, inventoryErr = invReader.LatestDeviceInventories(ctx, ids)
			}
			var unreadable InventoryLookupErrors
			batchFailed := inventoryErr != nil && !errors.As(inventoryErr, &unreadable)
			for _, state := range page.Devices {
				row := inventoryRow(state, now)
				summary := SummarizeCondition(state.Latest)
				row.Condition = &summary
				if hasInvReader {
					row.InventoryAware = true
					if batchFailed || unreadable[state.DeviceID] != nil {
						row.InventoryError = true
					} else if rev, found := inventories[state.DeviceID]; found {
						row.HasInventory = true
						row.GroupID = rev.Inventory.GroupID
						row.NetworkSegmentID = rev.Inventory.NetworkSegmentID
						row.Manufacturer, row.HardwareModel = rev.Inventory.Manufacturer, rev.Inventory.Model
						row.ManufactureYear, row.HardwareClass = rev.Inventory.ManufactureYear, rev.Inventory.HardwareClass
						if row.GroupID != "" {
							row.FleetGroupURL = "/console/fleet?scope=group&group_id=" + url.QueryEscape(row.GroupID)
						}
						if row.NetworkSegmentID != "" {
							row.FleetSegmentURL = "/console/fleet?scope=network_segment&network_segment_id=" + url.QueryEscape(row.NetworkSegmentID)
						}
					}
				}
				view.Rows = append(view.Rows, row)
			}
			view.State, view.Paged = "ready", after != ""
			if len(view.Rows) == 0 {
				view.State = "empty"
			}
			if page.NextAfter != nil {
				next := url.Values{"after": {*page.NextAfter}}
				if filter.Manufacturer != "" {
					next.Set("manufacturer", filter.Manufacturer)
				}
				if filter.Model != "" {
					next.Set("model", filter.Model)
				}
				view.NextURL = "/console/devices?" + next.Encode()
			}
			return view, http.StatusOK, inventoryErr
		}
	}
	switch {
	case errors.Is(err, ErrDeviceNotFound):
		view.State = "not-found"
		return view, http.StatusNotFound, nil
	case errors.Is(err, ErrDeviceQueryInvalid):
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	default:
		view.State = "error"
		return view, http.StatusServiceUnavailable, err
	}
}

func inventoryRow(state contracts.DeviceStateV1, now time.Time) InventoryRow {
	freshness := ClassifyFreshness(state.Latest, now)
	row := InventoryRow{ID: state.DeviceID, Name: state.Name, URL: "/console/devices/" + url.PathEscape(state.DeviceID),
		Freshness: freshness, FreshnessLabel: freshnessLabels[freshness], SigningKeyID: state.SigningKeyID,
		EnrolledAt: utc(state.EnrolledAt), LastSequence: state.LastSequence,
		AgentVersion: state.AgentVersion, ControllerVersion: version.Current(),
		AgentOutdated: version.Older(state.AgentVersion, version.Current())}
	if state.RevokedAt != nil {
		row.RevokedAt = utc(*state.RevokedAt)
	}
	latest := state.Latest
	if latest == nil {
		row.Sensors = sensorRows(contracts.MetricsV2{}, "")
		return row
	}
	row.HasSample, row.Sequence, row.Source = true, latest.Sequence, latest.Source
	row.FixtureSource = latest.Source != "endpoint"
	row.ObservedAt, row.ReceivedAt = utc(latest.CollectedAt), utc(latest.ReceivedAt)
	row.RequestSHA256 = latest.RequestSHA256
	if age := now.Sub(latest.CollectedAt); age < 0 {
		row.Age = "ahead of controller clock"
	} else {
		row.Age = humanAge(age) + " ago"
	}
	measured := "Reported by the endpoint."
	if row.FixtureSource {
		measured = "Reported by a fixture source, not endpoint collection."
	}
	row.Sensors, row.Measured = sensorRows(latest.Metrics, measured), measured
	return row
}

// utc keeps every console time in one zone so ages can be compared by eye.
func utc(t time.Time) string { return t.UTC().Format(time.RFC3339) }

var missingReasons = map[string]string{
	"sensor_unavailable": "Sensor unavailable on this device.",
	"not_applicable":     "Sensor does not apply to this device.",
	"permission_denied":  "Collection permission denied.",
	"collection_error":   "Collection failed; no measurement is available.",
}

// sensorRows lists every telemetry v2 metric with its unit. A missing or
// unreported metric stays Unknown with its reason; it is never shown as zero.
// Value keeps the reported number in the metric's own unit; byte rates also
// carry a readable Display such as "1.5 MB/s".
func sensorRows(metrics contracts.MetricsV2, measured string) []Sensor {
	var sensors []Sensor
	for _, item := range []struct {
		name, unit string
		metric     *contracts.MetricV2
	}{
		{"CPU utilization", "percent", metrics.CPUUtilization}, {"GPU utilization", "percent", metrics.GPUUtilization},
		{"Memory utilization", "percent", metrics.MemoryPercent}, {"Disk space used", "percent", metrics.DiskUsedPercent},
		{"Battery charge", "percent", metrics.BatteryPercent}, {"Temperature", "celsius", metrics.TemperatureC},
		{"Network latency", "milliseconds", metrics.NetworkLatencyMS}, {"GPU temperature", "celsius", metrics.GPUTemperatureC},
		{"CPU thermal throttle", "percent", metrics.ThermalThrottlePercent},
		{"Network received", "bytes_per_second", metrics.NetworkReceivedBPS}, {"Network sent", "bytes_per_second", metrics.NetworkSentBPS},
	} {
		sensor := Sensor{Name: item.name, Value: "Unknown", Unit: item.unit, Explanation: "Not reported in this sample.", Missing: SensorUnreported}
		switch {
		case item.metric == nil:
		case item.metric.Value != nil:
			sensor.Missing = ""
			sensor.Value, sensor.Unit = strconv.FormatFloat(*item.metric.Value, 'f', -1, 64), item.metric.Unit
			sensor.Explanation, sensor.Measured = measured, true
			if sensor.Unit == "bytes_per_second" {
				sensor.Display = byteRate(*item.metric.Value)
			}
		default:
			sensor.Unit = item.metric.Unit
			sensor.Missing = item.metric.MissingReason
			sensor.Denied = item.metric.MissingReason == "permission_denied"
			sensor.Explanation = missingReasons[item.metric.MissingReason]
			if sensor.Explanation == "" {
				sensor.Explanation = "Missing: " + item.metric.MissingReason + "."
			}
		}
		sensors = append(sensors, sensor)
	}
	return sensors
}

// byteRate renders bytes per second with decimal prefixes and three
// significant digits: "0 B/s", "950 B/s", "1.5 kB/s", "12.3 MB/s".
func byteRate(v float64) string {
	units := []string{"B/s", "kB/s", "MB/s", "GB/s", "TB/s"}
	i := 0
	for v >= 999.5 && i < len(units)-1 {
		v /= 1000
		i++
	}
	switch {
	case i == 0 || v >= 99.95:
		return strconv.FormatFloat(math.Round(v), 'f', -1, 64) + " " + units[i]
	case v >= 9.995:
		return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64) + " " + units[i]
	}
	return strconv.FormatFloat(math.Round(v*100)/100, 'f', -1, 64) + " " + units[i]
}

// priceReason reads only the public manufacturer, part number, and model strings.
// It judges partNumber when present (matching internal/controller/part_prices.go),
// falling back to model when partNumber is blank.
func priceReason(manufacturer, partNumber, model string) string {
	candidate := strings.TrimSpace(partNumber)
	if candidate == "" {
		candidate = model
	}
	_, reason := pricing.InventoryPart(manufacturer, candidate)
	return reason
}
