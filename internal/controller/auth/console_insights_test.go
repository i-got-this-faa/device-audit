package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"sync"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

// browserInsights runs the real condition rules and cohort aggregation over
// testdata/fleet-100.json, a fixture derived from the synthetic 100-node
// fleet dataset. Each node is one snapshot, so the fixture backcasts a daily
// history from the node's own lifetime totals: one battery charge cycle a
// day, and SSD endurance used per power-on hour at 24 hours a day for rack
// servers and 8 for other devices. These are fixture assumptions, not
// measurements.
type browserInsights struct{}

type browserNode struct {
	Manufacturer string                `json:"manufacturer"`
	Model        string                `json:"model"`
	FormFactor   string                `json:"form_factor"`
	Metrics      contracts.MetricsV2   `json:"metrics"`
	Condition    contracts.ConditionV1 `json:"condition"`
	inventory    *contracts.InventoryV2
}

var browserFleet = sync.OnceValue(func() []browserNode {
	data, err := os.ReadFile("testdata/fleet-100.json")
	if err != nil {
		panic(err)
	}
	var fixture struct {
		Nodes []browserNode `json:"nodes"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		panic(err)
	}
	for i := range fixture.Nodes {
		node := &fixture.Nodes[i]
		if err := node.Condition.Validate(); err != nil {
			panic(err)
		}
		// The agent's SMBIOS normalizer turns vendor strings into catalog labels.
		profile := telemetry.ProfileFromSMBIOS(telemetry.SMBIOSSystem{Manufacturer: node.Manufacturer, Product: node.Model,
			Chassis: browserChassis[node.FormFactor]}, time.Now())
		if profile == nil {
			panic("fixture node has no usable hardware profile: " + node.Model)
		}
		inventory := profile.Inventory()
		node.inventory = &inventory
	}
	return fixture.Nodes
})

// SMBIOS chassis types for the dataset's form factors.
var browserChassis = map[string]int{"laptop": 10, "desktop": 3, "Tower": 7, "SFF": 15, "Tiny": 35, "Micro": 35, "AIO": 13, "rack": 23}

func (browserInsights) HardwareCatalog(context.Context, int) ([]webconsole.HardwareCatalogEntry, error) {
	type catalogKey struct {
		manufacturer  string
		model         string
		hardwareClass string
	}
	counts := make(map[catalogKey]int)
	for _, node := range browserFleet() {
		counts[catalogKey{
			manufacturer:  node.inventory.Manufacturer,
			model:         node.inventory.Model,
			hardwareClass: node.inventory.HardwareClass,
		}]++
	}
	catalog := make([]webconsole.HardwareCatalogEntry, 0, len(counts))
	for key, devices := range counts {
		catalog = append(catalog, webconsole.HardwareCatalogEntry{
			Manufacturer:  key.manufacturer,
			Model:         key.model,
			HardwareClass: key.hardwareClass,
			Devices:       devices,
		})
	}
	slices.SortFunc(catalog, func(a, b webconsole.HardwareCatalogEntry) int {
		if cmp := (contracts.ReliabilityCohortKeyV1{Manufacturer: a.Manufacturer, Model: a.Model}).Compare(contracts.ReliabilityCohortKeyV1{Manufacturer: b.Manufacturer, Model: b.Model}); cmp != 0 {
			return cmp
		}
		if a.HardwareClass < b.HardwareClass {
			return -1
		}
		if a.HardwareClass > b.HardwareClass {
			return 1
		}
		return 0
	})
	return catalog, nil
}

func (browserInsights) FleetReliability(_ context.Context, request contracts.FleetReliabilityRequestV1) (contracts.FleetReliabilityV1, error) {
	var days []lifecycle.ReliabilityDay
	last := request.End.AddDate(0, 0, -1)
	for i, node := range browserFleet() {
		load := browserLoadAssessment(node.Metrics)
		for day := request.Start; day.Before(request.End); day = day.AddDate(0, 0, 1) {
			evidence := make(lifecycle.ReliabilityDayEvidence)
			assessment := health.AssessCondition(health.ConditionInput{Latest: browserBackcast(node, last.Sub(day).Hours()/24)})
			for _, a := range []health.ConditionAssessment{assessment, load} {
				for _, finding := range a.Findings {
					if layer, issue, mode, ok := lifecycle.ReliabilityConditionFinding(finding); ok {
						lifecycle.AddReliabilityFinding(evidence, layer, issue, mode, finding.Signal)
					}
				}
			}
			days = append(days, lifecycle.ReliabilityDay{DeploymentID: browserDeploymentID, DeviceID: fmt.Sprintf("device:fleet-%03d", i),
				Day: day, Inventory: node.inventory, TelemetryObserved: true, DeviceEvidence: evidence,
				Wear: lifecycle.ReliabilityWearReadings(assessment)})
		}
	}
	return lifecycle.AggregateFleetReliability(browserDeploymentID, request, days)
}

// browserLoadAssessment grades a day of hourly samples at the snapshot values.
func browserLoadAssessment(metrics contracts.MetricsV2) health.ConditionAssessment {
	hourly := make([]contracts.MetricsV2, 24)
	for i := range hourly {
		hourly[i] = metrics
	}
	operational := health.OperationalSummaryFrom(24*time.Hour, hourly)
	return health.AssessCondition(health.ConditionInput{Operational: &operational})
}

// browserBackcast returns the node's condition daysBefore the snapshot.
func browserBackcast(node browserNode, daysBefore float64) *contracts.ConditionV1 {
	condition := node.Condition
	condition.Batteries = slices.Clone(node.Condition.Batteries)
	for i := range condition.Batteries {
		b := &condition.Batteries[i]
		share, ok := b.BatteryHealthPercent()
		if !ok || b.CycleCount == nil || b.CycleCount.Value == nil || *b.CycleCount.Value <= 0 || share >= 100 {
			continue
		}
		lossPerCycle := (100 - share) / *b.CycleCount.Value
		full := math.Min(*b.DesignCapacity.Value, *b.FullChargeCapacity.Value+*b.DesignCapacity.Value*lossPerCycle*daysBefore/100)
		b.FullChargeCapacity = &contracts.MetricV2{Value: &full, Unit: b.FullChargeCapacity.Unit}
	}
	condition.Storage = slices.Clone(node.Condition.Storage)
	hoursPerDay := 8.0
	if node.FormFactor == "rack" {
		hoursPerDay = 24
	}
	for i := range condition.Storage {
		s := &condition.Storage[i]
		if s.PercentageUsed == nil || s.PercentageUsed.Value == nil || s.PowerOnHours == nil || s.PowerOnHours.Value == nil || *s.PowerOnHours.Value <= 0 {
			continue
		}
		// NVMe reports whole percentages.
		used := math.Round(math.Max(0, *s.PercentageUsed.Value - *s.PercentageUsed.Value / *s.PowerOnHours.Value * hoursPerDay * daysBefore))
		s.PercentageUsed = &contracts.MetricV2{Value: &used, Unit: s.PercentageUsed.Unit}
	}
	return &condition
}

func (browserInsights) StartupSummary(context.Context, time.Time, time.Time) (webconsole.StartupSummary, error) {
	median, p95 := int64(32000), int64(90400)
	return webconsole.StartupSummary{Starts: 12, Devices: 6, Unclean: 2, Timed: 10, MedianMS: &median, P95MS: &p95}, nil
}
