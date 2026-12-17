package auth

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

type previewEntry struct {
	id   string
	node browserNode
}

// previewFleetDevices exposes all 95 nodes from testdata/fleet-100.json across
// Dashboard, Devices, Device detail, History, Predictions, and Fleet views for
// TestConsolePreview without altering the 3-device browser acceptance fixture.
type previewFleetDevices struct {
	entries []previewEntry
	byID    map[string]int
}

func slugDevicePart(s string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func newPreviewFleetDevices() *previewFleetDevices {
	nodes := browserFleet()
	seen := make(map[string]int, len(nodes))
	entries := make([]previewEntry, 0, len(nodes))
	for _, node := range nodes {
		base := slugDevicePart(node.inventory.Manufacturer + " " + node.inventory.Model)
		if base == "" {
			base = "device"
		}
		seen[base]++
		id := fmt.Sprintf("%s-%02d", base, seen[base])
		entries = append(entries, previewEntry{id: id, node: node})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].id < entries[j].id })
	byID := make(map[string]int, len(entries))
	for i, entry := range entries {
		byID[entry.id] = i
		entries[i].node = previewSyntheticReadings(entry.node, i)
	}
	return &previewFleetDevices{entries: entries, byID: byID}
}

// Synthetic preview readings for metrics the dataset predates. They are
// deterministic functions of the fixture temperature and the sorted device
// index, are served with Source "fixture", and are not measurements.
const (
	previewThrottleFromC      = 68.0 // fixture system temperature where throttling starts
	previewThrottlePerDegree  = 3.5  // percent of performance withheld per degree above it
	previewMemoryWindowHours  = 30 * 24
	previewCorrectedEvery     = 19 // every 19th device (offset 7) logs corrected memory errors
	previewCorrectedOffset    = 7
	previewUncorrectedIndex   = 45 // one device also logs an uncorrected memory error
	previewBaseReceivedBPS    = 40_000.0
	previewReceivedSpreadBPS  = 2_500_000.0
	previewSentToReceivedPart = 4.0
)

func previewSyntheticReadings(node browserNode, index int) browserNode {
	metric := func(v float64, unit string) *contracts.MetricV2 { return &contracts.MetricV2{Value: &v, Unit: unit} }
	m := node.Metrics
	throttle := 0.0
	if t := m.TemperatureC; t != nil && t.Value != nil && *t.Value > previewThrottleFromC {
		throttle = math.Round((*t.Value-previewThrottleFromC)*previewThrottlePerDegree*10) / 10
	}
	m.ThermalThrottlePercent = metric(math.Min(throttle, 100), "percent")
	received := previewBaseReceivedBPS + float64((index*7919)%1000)/1000*previewReceivedSpreadBPS
	m.NetworkReceivedBPS = metric(math.Round(received), "bytes_per_second")
	m.NetworkSentBPS = metric(math.Round(received/previewSentToReceivedPart), "bytes_per_second")
	// Match packages/telemetry/sensors_parse.go BatteryReadings: machines
	// without a system battery report not_applicable rather than unavailable.
	if m.BatteryPercent == nil && len(node.Condition.Batteries) == 0 {
		m.BatteryPercent = &contracts.MetricV2{Unit: "percent", MissingReason: "not_applicable"}
	}
	node.Metrics = m

	corrected, uncorrected := 0.0, 0.0
	if index%previewCorrectedEvery == previewCorrectedOffset {
		corrected = float64(3 + index%5)
	}
	if index == previewUncorrectedIndex {
		uncorrected = 1
	}
	node.Condition.Memory = &contracts.MemoryConditionV1{WindowHours: previewMemoryWindowHours,
		CorrectedErrors: metric(corrected, "count"), UncorrectedErrors: metric(uncorrected, "count")}
	return node
}

func (p *previewFleetDevices) indexOf(id string) (int, bool) {
	idx, ok := p.byID[id]
	return idx, ok
}

// previewComponentModels returns catalog CPU, memory, NIC and (when the node
// reports GPU metrics) accelerator models matched to the fixture node's maker,
// model and role. These are preview labels, not measurements.
func previewComponentModels(node browserNode) (cpu, memory, network, gpu string) {
	switch node.Model {
	case "Latitude 5450":
		return "Intel Core Ultra 5 125U", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", ""
	case "EliteBook 840 G11":
		return "Intel Core Ultra 7 155U", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", ""
	case "ThinkPad T14 Gen 5":
		return "Intel Core Ultra 5 125U", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", ""
	case "ExpertBook B5":
		return "Intel Core Ultra 7 155U", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", ""

	case "Legion 5 16IRX9":
		return "Intel Core i7-14650HX", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4060 Laptop GPU"
	case "Legion Pro 5 16IRX9":
		return "Intel Core i7-14650HX", "32 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4070 Laptop GPU"
	case "LOQ 15IRX9":
		return "Intel Core i7-13650HX", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4050 Laptop GPU"
	case "LOQ 15AHP9":
		return "AMD Ryzen 7 8845HS", "16 GB DDR5-5600 SODIMM", "MediaTek Wi-Fi 6E MT7922", "NVIDIA GeForce RTX 4060 Laptop GPU"
	case "TUF Gaming F15 FX507":
		return "Intel Core i7-13620H", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4050 Laptop GPU"
	case "TUF Gaming F16 FX607":
		return "Intel Core i7-13650HX", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4060 Laptop GPU"
	case "TUF Gaming A15 FA507":
		return "AMD Ryzen 7 7735HS", "16 GB DDR5-4800 SODIMM", "MediaTek Wi-Fi 6E MT7922", "NVIDIA GeForce RTX 4060 Laptop GPU"
	case "Nitro V 15 ANV15-51":
		return "Intel Core i5-13420H", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4050 Laptop GPU"
	case "Nitro V 16 ANV16-71":
		return "Intel Core i7-13620H", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4060 Laptop GPU"
	case "Nitro V 16 ANV16-41":
		return "AMD Ryzen 7 8845HS", "16 GB DDR5-5600 SODIMM", "MediaTek Wi-Fi 6E MT7922", "NVIDIA GeForce RTX 4050 Laptop GPU"
	case "Predator Helios Neo 16 PHN16-72":
		return "Intel Core i7-14700HX", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4060 Laptop GPU"
	case "Predator Helios 16 PH16-72":
		return "Intel Core i9-14900HX", "32 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4080 Laptop GPU"
	case "Victus 15-fa1093dx":
		return "Intel Core i5-12500H", "8 GB DDR4-3200 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4050 Laptop GPU"
	case "Victus 16t-r000":
		return "Intel Core i7-13620H", "16 GB DDR5-5600 SODIMM", "Intel Wi-Fi 6E AX211", "NVIDIA GeForce RTX 4050 Laptop GPU"
	case "Victus 16-s0010nr", "Victus 16-s0073cl":
		return "AMD Ryzen 5 7640HS", "16 GB DDR5-5600 SODIMM", "MediaTek Wi-Fi 6E MT7922", "NVIDIA GeForce RTX 4050 Laptop GPU"
	case "Victus 16-s1000":
		return "AMD Ryzen 7 8845HS", "16 GB DDR5-5600 SODIMM", "MediaTek Wi-Fi 6E MT7922", "NVIDIA GeForce RTX 4060 Laptop GPU"

	case "OptiPlex 7020":
		return "Intel Core i7-14700", "16 GB DDR5-4800 UDIMM", "Intel Ethernet I219-LM", ""
	case "OptiPlex 7020 Tower", "OptiPlex 7020 SFF", "OptiPlex 7020 Micro":
		return "Intel Core i5-14500T", "16 GB DDR5-4800 UDIMM", "Intel Ethernet I219-LM", ""
	case "OptiPlex 7010 Tower", "OptiPlex 7010 SFF", "OptiPlex 7010 Micro":
		return "Intel Core i5-13500T", "8 GB DDR4-3200 UDIMM", "Intel Ethernet I219-LM", ""
	case "OptiPlex 3000 Tower", "OptiPlex 3000 SFF", "OptiPlex 3000 Micro":
		return "Intel Core i5-12500T", "8 GB DDR4-3200 UDIMM", "Intel Ethernet I219-LM", ""
	case "OptiPlex 7420 AIO":
		return "Intel Core i7-14700T", "16 GB DDR5-4800 UDIMM", "Intel Wi-Fi 6E AX211", ""
	case "EliteDesk 800 G9":
		return "Intel Core i7-13700", "16 GB DDR5-4800 UDIMM", "Intel Ethernet I219-LM", ""
	case "ExpertCenter D700":
		return "Intel Core i5-13500", "16 GB DDR4-3200 UDIMM", "Realtek RTL8111H", ""
	case "ThinkCentre M90q Gen 5":
		return "Intel Core i7-13700T", "16 GB DDR5-4800 UDIMM", "Intel Ethernet I219-LM", ""
	case "ThinkCentre M90q Gen 5 Tiny":
		return "Intel Core i7-13700T", "16 GB DDR5-4800 SODIMM", "Intel Ethernet I219-LM", ""
	case "ThinkCentre M90t Gen 5 Tower":
		return "Intel Core i7-13700", "16 GB DDR5-4800 UDIMM", "Intel Ethernet I219-LM", ""
	case "ThinkCentre M70t Gen 5 Tower":
		return "Intel Core i5-13400", "8 GB DDR5-4800 UDIMM", "Intel Ethernet I219-LM", ""
	case "ThinkCentre M70s Gen 5 SFF":
		return "Intel Core i5-13400", "8 GB DDR5-4800 UDIMM", "Intel Ethernet I219-LM", ""
	case "ThinkCentre M70q Gen 5 Tiny":
		return "Intel Core i5-13400T", "8 GB DDR5-4800 SODIMM", "Intel Ethernet I219-LM", ""
	case "ThinkCentre Neo 50q Gen 4 Tiny":
		return "Intel Core i5-13420H", "8 GB DDR5-4800 SODIMM", "Realtek RTL8111H", ""

	case "PowerEdge R760xa":
		return "Intel Xeon Gold 6438Y+", "256 GB DDR5-4800 RDIMM", "Broadcom BCM57414 25GbE", "NVIDIA L40S"
	case "PowerEdge R660":
		return "Intel Xeon Gold 6430", "128 GB DDR5-4800 RDIMM", "Broadcom BCM57416 10GbE", "NVIDIA L4"
	case "ProLiant DL380a Gen11":
		return "Intel Xeon Gold 6448Y", "512 GB DDR5-4800 RDIMM", "Broadcom BCM57414 25GbE", "NVIDIA H100 NVL"
	case "ProLiant DL380 Gen11":
		return "Intel Xeon Gold 6430", "128 GB DDR5-4800 RDIMM", "Broadcom BCM57416 10GbE", "NVIDIA L40S"
	case "ThinkSystem SR675 V3":
		return "AMD EPYC 9354", "768 GB DDR5-4800 RDIMM", "Broadcom BCM57414 25GbE", "AMD Instinct MI300X"
	case "ThinkSystem SR650 V3":
		return "Intel Xeon Gold 6430", "128 GB DDR5-4800 RDIMM", "Broadcom BCM57416 10GbE", "NVIDIA L4"
	case "RS720-E11-RS12U":
		return "Intel Xeon Platinum 8468", "512 GB DDR5-4800 RDIMM", "Intel E810-XXV 25GbE", "NVIDIA H100 PCIe"
	case "RS720-E11":
		return "Intel Xeon Platinum 8468", "256 GB DDR5-4800 RDIMM", "Intel E810-XXV 25GbE", "NVIDIA L40S"
	}
	return cpu, memory, network, gpu
}

func (p *previewFleetDevices) inventoryOf(index int) contracts.InventoryV2 {
	node := p.entries[index].node
	inv := *node.inventory
	if inv.HardwareClass != "" {
		inv.GroupID = "group:" + inv.HardwareClass
	} else {
		inv.GroupID = "group:fleet"
	}
	if inv.Manufacturer != "" {
		inv.NetworkSegmentID = "seg:" + inv.Manufacturer
	}
	cpuModel, memoryModel, networkModel, gpuModel := previewComponentModels(node)
	components := make([]contracts.ComponentV2, 0, len(node.Condition.Storage)+len(node.Condition.Batteries)+4)
	// IDs follow the endpoint agent: cpu-0, memory-N, gpu-N, network-N, and
	// storage and battery IDs equal to the condition block's IDs.
	components = append(components,
		contracts.ComponentV2{ID: "cpu-0", Type: "cpu", Model: cpuModel},
		contracts.ComponentV2{ID: "memory-0", Type: "memory", Model: memoryModel},
		contracts.ComponentV2{ID: "network-0", Type: "network", Model: networkModel},
	)
	if gpuModel != "" && node.Metrics.GPUUtilization != nil {
		components = append(components, contracts.ComponentV2{ID: "gpu-0", Type: "gpu", Model: gpuModel})
	}
	for i, drive := range node.Condition.Storage {
		compID := drive.ID
		if compID == "" {
			compID = fmt.Sprintf("disk-%d", i)
		}
		model := strings.ToUpper(strings.TrimSpace(drive.BusType + " " + drive.MediaType))
		if model == "" {
			model = "storage"
		}
		components = append(components, contracts.ComponentV2{ID: compID, Type: "storage", Model: model})
	}
	for i, batt := range node.Condition.Batteries {
		compID := batt.ID
		if compID == "" {
			compID = fmt.Sprintf("battery-%d", i)
		}
		components = append(components, contracts.ComponentV2{ID: compID, Type: "battery", Model: "internal-battery"})
	}
	inv.Components = components
	return inv
}

func (p *previewFleetDevices) stateOf(index int, now time.Time) contracts.DeviceStateV1 {
	entry := p.entries[index]
	node := entry.node
	id := entry.id
	// Keep timestamps fresh (within 2 minutes) so Dashboard freshness reflects live preview.
	observed := now.UTC().Add(-time.Duration(index%90) * time.Second).Truncate(time.Second)
	cond := node.Condition
	return contracts.DeviceStateV1{
		DeviceID:     id,
		SigningKeyID: "key:" + id,
		EnrolledAt:   observed.Add(-90 * 24 * time.Hour),
		LastSequence: 90,
		Latest: &contracts.LatestSampleV1{
			Sequence:      90,
			Source:        "fixture",
			CollectedAt:   observed,
			ReceivedAt:    observed,
			RequestSHA256: strings.Repeat("0f", 32),
			Metrics:       node.Metrics,
			Sensors:       contracts.SensorStates(node.Metrics),
			Condition:     &cond,
		},
	}
}

func (p *previewFleetDevices) DeviceStates(_ context.Context, after string, limit int) (contracts.DeviceStatePageV1, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	now := time.Now()
	page := contracts.DeviceStatePageV1{Devices: []contracts.DeviceStateV1{}}
	for i, entry := range p.entries {
		id := entry.id
		if id <= after {
			continue
		}
		if len(page.Devices) == limit {
			next := page.Devices[len(page.Devices)-1].DeviceID
			page.NextAfter = &next
			break
		}
		page.Devices = append(page.Devices, p.stateOf(i, now))
	}
	return page, nil
}

func (p *previewFleetDevices) FilteredDeviceStates(_ context.Context, filter webconsole.DeviceHardwareFilter, after string, limit int) (contracts.DeviceStatePageV1, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	now := time.Now()
	page := contracts.DeviceStatePageV1{Devices: []contracts.DeviceStateV1{}}
	for i, entry := range p.entries {
		id := entry.id
		if id <= after {
			continue
		}
		inv := entry.node.inventory
		if inv == nil {
			continue
		}
		if filter.Manufacturer != "" && inv.Manufacturer != filter.Manufacturer {
			continue
		}
		if filter.Model != "" && inv.Model != filter.Model {
			continue
		}
		if len(page.Devices) == limit {
			next := page.Devices[len(page.Devices)-1].DeviceID
			page.NextAfter = &next
			break
		}
		page.Devices = append(page.Devices, p.stateOf(i, now))
	}
	return page, nil
}

func (p *previewFleetDevices) DeviceState(_ context.Context, id string) (contracts.DeviceStateV1, error) {
	idx, ok := p.indexOf(id)
	if !ok {
		return contracts.DeviceStateV1{}, webconsole.ErrDeviceNotFound
	}
	return p.stateOf(idx, time.Now()), nil
}

func (p *previewFleetDevices) LatestDeviceInventory(_ context.Context, id string) (contracts.InventoryRecordV1, bool, error) {
	idx, ok := p.indexOf(id)
	if !ok {
		return contracts.InventoryRecordV1{}, false, nil
	}
	now := time.Now().UTC().Truncate(time.Second)
	return contracts.InventoryRecordV1{
		SchemaVersion: contracts.InventoryRecordV1Version,
		DeploymentID:  browserDeploymentID,
		DeviceID:      id,
		Revision:      1,
		ObservedAt:    now.Add(-time.Hour),
		RecordedAt:    now.Add(-time.Hour),
		Inventory:     p.inventoryOf(idx),
	}, true, nil
}

func (p *previewFleetDevices) LatestDeviceInventories(_ context.Context, ids []string) (map[string]contracts.InventoryRecordV1, error) {
	now := time.Now().UTC().Truncate(time.Second)
	out := make(map[string]contracts.InventoryRecordV1, len(ids))
	for _, id := range ids {
		idx, ok := p.indexOf(id)
		if !ok {
			continue
		}
		out[id] = contracts.InventoryRecordV1{
			SchemaVersion: contracts.InventoryRecordV1Version,
			DeploymentID:  browserDeploymentID,
			DeviceID:      id,
			Revision:      1,
			ObservedAt:    now.Add(-time.Hour),
			RecordedAt:    now.Add(-time.Hour),
			Inventory:     p.inventoryOf(idx),
		}
	}
	return out, nil
}

func (p *previewFleetDevices) TelemetryHistory(_ context.Context, id string, from, to time.Time, after string, _ int) (contracts.TelemetryHistoryV1, error) {
	idx, ok := p.indexOf(id)
	if !ok {
		return contracts.TelemetryHistoryV1{}, webconsole.ErrDeviceNotFound
	}
	if !from.Before(to) || to.Sub(from) > contracts.TelemetryHistoryWindowMaxV1 {
		return contracts.TelemetryHistoryV1{}, webconsole.ErrDeviceQueryInvalid
	}
	node := p.entries[idx].node
	page := contracts.TelemetryHistoryV1{From: from, To: to, Samples: []contracts.HistorySampleV1{}}
	if after != "" {
		return page, nil
	}
	for i := range 6 {
		collected := to.Add(-time.Duration(6-i) * 15 * time.Minute).Truncate(time.Second)
		if collected.Before(from) {
			continue
		}
		page.Samples = append(page.Samples, contracts.HistorySampleV1{
			Sequence:      uint64(85 + i),
			Source:        "fixture",
			CollectedAt:   collected,
			ReceivedAt:    collected,
			RequestSHA256: strings.Repeat("0f", 32),
			Metrics:       node.Metrics,
		})
	}
	return page, nil
}

func (p *previewFleetDevices) predictionRecord(idx int, asOf time.Time) contracts.PredictionHistoryRecordV1 {
	cond := p.entries[idx].node.Condition
	assessment := health.AssessCondition(health.ConditionInput{Latest: &cond})
	status := assessment.Status
	if status == "" {
		status = "unknown"
	}
	return contracts.PredictionHistoryRecordV1{
		ID:           uint64(idx + 1),
		AsOf:         asOf,
		RecordedAt:   asOf,
		RulesVersion: "condition-rules.v1",
		RuleReason:   "condition_snapshot",
		ModelStatus:  "unavailable",
		Features:     contracts.PredictionFeatureRefV1{FeatureVersion: "ct03.v1", Status: "missing"},
		Health:       contracts.HealthV2{Status: status, ProbabilityUnit: "probability"},
	}
}

func (p *previewFleetDevices) PredictionHistory(_ context.Context, id string, from, to time.Time, after string, _ int) (contracts.PredictionHistoryV1, error) {
	idx, ok := p.indexOf(id)
	if !ok {
		return contracts.PredictionHistoryV1{}, webconsole.ErrDeviceNotFound
	}
	if !from.Before(to) || to.Sub(from) > contracts.PredictionHistoryWindowMaxV1 {
		return contracts.PredictionHistoryV1{}, webconsole.ErrDeviceQueryInvalid
	}
	page := contracts.PredictionHistoryV1{From: from, To: to, Records: []contracts.PredictionHistoryRecordV1{}}
	if after != "" {
		return page, nil
	}
	asOf := to.Add(-5 * time.Minute).UTC().Truncate(time.Second)
	page.Records = append(page.Records, p.predictionRecord(idx, asOf))
	return page, nil
}

func (p *previewFleetDevices) LatestPrediction(_ context.Context, id string) (contracts.LatestPredictionV1, error) {
	idx, ok := p.indexOf(id)
	if !ok {
		return contracts.LatestPredictionV1{}, webconsole.ErrDeviceNotFound
	}
	now := time.Now().UTC().Truncate(time.Second)
	rec := p.predictionRecord(idx, now.Add(-5*time.Minute))
	return contracts.LatestPredictionV1{EvaluatedAt: now, Record: rec, CurrentHealth: rec.Health}, nil
}

func (p *previewFleetDevices) FleetDevices(_ context.Context, query webconsole.FleetDevicesQuery) (webconsole.FleetDevicesResponse, error) {
	now := time.Now().UTC().Truncate(time.Second)
	limit := query.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	scope := query.Scope
	if scope == "" {
		scope = "enterprise"
	}
	groups := map[string]struct{}{}
	segments := map[string]struct{}{}
	compTypes := map[string]struct{}{}
	var matched []webconsole.FleetDeviceSummary
	meta := webconsole.FleetMetadataSummary{}

	for i, entry := range p.entries {
		id := entry.id
		inv := p.inventoryOf(i)
		if inv.GroupID != "" {
			groups[inv.GroupID] = struct{}{}
		}
		if inv.NetworkSegmentID != "" {
			segments[inv.NetworkSegmentID] = struct{}{}
		}
		comps := make([]webconsole.InventoryComponentRow, 0, len(inv.Components))
		hasType := query.ComponentType == ""
		for _, c := range inv.Components {
			compTypes[c.Type] = struct{}{}
			if c.Type == query.ComponentType {
				hasType = true
			}
			comps = append(comps, webconsole.InventoryComponentRow{ID: c.ID, Type: c.Type, Model: c.Model})
		}
		if query.GroupID != "" && inv.GroupID != query.GroupID {
			continue
		}
		if query.NetworkSegmentID != "" && inv.NetworkSegmentID != query.NetworkSegmentID {
			continue
		}
		if query.DeviceID != "" && id != query.DeviceID {
			continue
		}
		if !hasType {
			continue
		}
		meta.EnrolledDevicesInScope++
		meta.InventoriedDevicesInScope++
		observed := now.Add(-time.Duration(i%90) * time.Second).Format(time.RFC3339)
		matched = append(matched, webconsole.FleetDeviceSummary{
			DeviceID:            id,
			SigningKeyID:        "key:" + id,
			EnrolledAt:          now.Add(-90 * 24 * time.Hour).Format(time.RFC3339),
			HasSample:           true,
			LastObservedAt:      observed,
			FixtureSource:       true,
			HasInventory:        true,
			InventoryRevision:   1,
			InventoryObservedAt: now.Add(-time.Hour).Format(time.RFC3339),
			GroupID:             inv.GroupID,
			NetworkSegmentID:    inv.NetworkSegmentID,
			Components:          comps,
		})
	}

	var paged []webconsole.FleetDeviceSummary
	var nextAfter *string
	for _, dev := range matched {
		if dev.DeviceID <= query.After {
			continue
		}
		if len(paged) == limit {
			next := paged[len(paged)-1].DeviceID
			nextAfter = &next
			break
		}
		paged = append(paged, dev)
	}
	if paged == nil {
		paged = []webconsole.FleetDeviceSummary{}
	}
	return webconsole.FleetDevicesResponse{
		SchemaVersion:    "device-audit.fleet-devices.v1",
		DeploymentID:     browserDeploymentID,
		Scope:            scope,
		GroupID:          query.GroupID,
		NetworkSegmentID: query.NetworkSegmentID,
		DeviceID:         query.DeviceID,
		ComponentType:    query.ComponentType,
		EmptyGroup:       len(matched) == 0,
		TotalMatching:    len(matched),
		Limit:            limit,
		NextAfter:        nextAfter,
		Metadata:         meta,
		Filters: webconsole.FleetFilterOptions{
			Groups:          sortedSet(groups),
			NetworkSegments: sortedSet(segments),
			ComponentTypes:  sortedSet(compTypes),
		},
		Devices: paged,
	}, nil
}

func (p *previewFleetDevices) FleetDiagnostics(_ context.Context, query webconsole.FleetDiagnosticsQuery) (webconsole.FleetDiagnosticsResponse, error) {
	scope := query.Scope
	if scope == "" {
		scope = "enterprise"
	}
	return webconsole.FleetDiagnosticsResponse{
		SchemaVersion: "device-audit.fleet-diagnostics.v1",
		DeploymentID:  browserDeploymentID,
		Scope:         scope,
		EmptyScope:    true,
		Limit:         50,
		Diagnostics:   []webconsole.FleetDiagnosticEntry{},
	}, nil
}

func (p *previewFleetDevices) FleetCohortTrends(_ context.Context, _ contracts.ComponentCohortsRequestV1) (contracts.ComponentCohortsV1, contracts.ComponentBatchRecommendationsV1, error) {
	return contracts.ComponentCohortsV1{
		Schema:  contracts.ComponentCohortsSchemaV1,
		Status:  "insufficient_evidence",
		Cohorts: []contracts.ComponentCohortV1{},
	}, contracts.ComponentBatchRecommendationsV1{
		SchemaVersion:   contracts.ComponentBatchRecommendationsSchemaV1,
		Status:          "insufficient_evidence",
		Recommendations: []contracts.ComponentBatchRecommendationV1{},
	}, nil
}

// consolePreviewFixture wires all 95 nodes from testdata/fleet-100.json across
// Dashboard, Devices, Fleet, and Hardware Insights for TestConsolePreview.
func consolePreviewFixture(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	consoleUI, err := webconsole.NewConsoleUI(os.Getenv("DEVICE_AUDIT_CONSOLE_UI_ORIGIN"))
	if err != nil {
		t.Fatal(err)
	}
	webconsole.RegisterConsoleUI(mux, consoleUI)
	app := httptest.NewTLSServer(mux)
	t.Cleanup(app.Close)
	provider := &fixtureProvider{callback: app.URL + "/auth/callback"}
	provider.use("viewer:preview", RoleViewer)
	s, err := NewService(Config{
		Issuer:       GitHubIssuer,
		PublicOrigin: app.URL,
		Store:        newMemoryStore(),
		Provider:     provider,
		RequiredAMR:  "mfa",
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Register(mux)
	preview := newPreviewFleetDevices()
	s.devices = preview
	s.UseFleet(preview)
	s.UseDiagnostics(&browserDiagnostics{now: time.Now})
	s.UseLifecycle(newBrowserLifecycleFixture(t, s.now))
	s.federated = browserFederated{}
	s.UseInsights(browserInsights{})
	return app
}

// The preview fleet carries the agent's newer readings and component IDs, so
// the dashboard's CPU and RAM tiles have something to grade.
func TestConsolePreviewFixtureCarriesAgentReadings(t *testing.T) {
	preview := newPreviewFleetDevices()
	view, err := webconsole.Overview(context.Background(), preview, false, time.Now())
	if err != nil || view.State != "ready" {
		t.Fatalf("overview: %v %+v", err, view)
	}
	subs := map[string]webconsole.OverviewSubsystem{}
	for _, sub := range view.Subsystems {
		subs[sub.Key] = sub
	}
	if cpu := subs["cpu"]; cpu.Checked != view.Total || cpu.Flagged == 0 || cpu.Flagged == view.Total {
		t.Fatalf("cpu = %+v of %d", cpu, view.Total)
	}
	if ram := subs["ram"]; ram.Checked != view.Total || ram.Critical != 1 || ram.Flagged < 2 {
		t.Fatalf("ram = %+v of %d", ram, view.Total)
	}
	for i := range preview.entries {
		inv := preview.inventoryOf(i)
		cond := preview.entries[i].node.Condition
		ids := map[string]string{}
		for _, c := range inv.Components {
			ids[c.ID] = c.Type
		}
		for _, want := range []string{"cpu-0", "memory-0", "network-0"} {
			if ids[want] == "" {
				t.Fatalf("%s lacks %s: %v", preview.entries[i].id, want, ids)
			}
		}
		for _, s := range cond.Storage {
			if ids[s.ID] != "storage" {
				t.Fatalf("%s storage %s not in inventory %v", preview.entries[i].id, s.ID, ids)
			}
		}
		for _, b := range cond.Batteries {
			if ids[b.ID] != "battery" {
				t.Fatalf("%s battery %s not in inventory %v", preview.entries[i].id, b.ID, ids)
			}
		}
		if err := inv.Validate(); err != nil {
			t.Fatalf("%s inventory: %v", preview.entries[i].id, err)
		}
		if err := cond.Validate(); err != nil {
			t.Fatalf("%s condition: %v", preview.entries[i].id, err)
		}
		bp := preview.entries[i].node.Metrics.BatteryPercent
		if len(cond.Batteries) == 0 {
			if bp == nil || bp.Value != nil || bp.Unit != "percent" || bp.MissingReason != "not_applicable" {
				t.Fatalf("%s without battery has battery_percent=%+v, want not_applicable", preview.entries[i].id, bp)
			}
		} else if bp == nil || bp.Value == nil || bp.Unit != "percent" {
			t.Fatalf("%s with battery has battery_percent=%+v, want measured percent", preview.entries[i].id, bp)
		}
	}
}
