package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const catalogSchema = "device-audit.demo-fleet.v1"

// node is one simulated endpoint in the committed catalog. Hostnames and
// machine IDs are demo identifiers. The readings are fixture inputs, not
// measurements from a physical machine.
type node struct {
	DeviceID         string   `json:"device_id"`
	Hostname         string   `json:"hostname"`
	MachineID        string   `json:"machine_id"`
	Role             string   `json:"role"`
	GroupID          string   `json:"group_id"`
	NetworkSegmentID string   `json:"network_segment_id"`
	OS               string   `json:"os"`
	CPUModel         string   `json:"cpu_model"`
	Memory           string   `json:"memory"`
	StorageModel     string   `json:"storage_model"`
	Condition        string   `json:"condition"`
	Freshness        string   `json:"freshness"`
	FailureMode      string   `json:"failure_mode"`
	CPUPercent       float64  `json:"cpu_percent"`
	MemoryPercent    float64  `json:"memory_percent"`
	DiskPercent      float64  `json:"disk_percent"`
	BatteryPercent   *float64 `json:"battery_percent"`
	TemperatureC     float64  `json:"temperature_c"`
	LatencyMS        float64  `json:"latency_ms"`
}

type catalog struct {
	Schema      string `json:"schema"`
	Description string `json:"description"`
	Nodes       []node `json:"nodes"`
}

func loadCatalog(path string) (catalog, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return catalog{}, err
	}
	var cat catalog
	if err := json.Unmarshal(data, &cat); err != nil {
		return catalog{}, err
	}
	if err := cat.validate(); err != nil {
		return catalog{}, err
	}
	return cat, nil
}

// demoLabel keeps an identifier usable as a single path segment. A prefix
// check alone would accept "demo-../../.ssh" and filepath.Join would write
// outside the endpoint state directory.
func demoLabel(id, prefix string) bool {
	if !strings.HasPrefix(id, prefix) || len(id) <= len(prefix) || len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}

func (c catalog) validate() error {
	if c.Schema != catalogSchema {
		return fmt.Errorf("catalog schema must be %s", catalogSchema)
	}
	if len(c.Nodes) != 40 {
		return fmt.Errorf("catalog must list 40 nodes, got %d", len(c.Nodes))
	}
	seen := map[string]bool{}
	for i, n := range c.Nodes {
		if n.DeviceID != n.Hostname || !demoLabel(n.DeviceID, "demo-") {
			return fmt.Errorf("node %d: device_id must be a demo- hostname of letters, digits and hyphens", i)
		}
		if !demoLabel(n.MachineID, "demo-mid-") {
			return fmt.Errorf("%s: machine_id must be a demo-mid- label of letters, digits and hyphens", n.DeviceID)
		}
		if seen[n.DeviceID] {
			return fmt.Errorf("duplicate device_id %s", n.DeviceID)
		}
		seen[n.DeviceID] = true
		if !strings.HasPrefix(n.GroupID, "demo:") || !strings.HasPrefix(n.NetworkSegmentID, "demo:") {
			return fmt.Errorf("%s: group and segment must be demo ids", n.DeviceID)
		}
		if !strings.Contains(n.OS, "simulated") || !strings.Contains(n.CPUModel, "simulated") || !strings.Contains(n.StorageModel, "simulated") {
			return fmt.Errorf("%s: hardware strings must say simulated", n.DeviceID)
		}
		switch n.Condition {
		case "healthy", "degraded", "critical", "unknown", "not-reported":
		default:
			return fmt.Errorf("%s: unknown condition %q", n.DeviceID, n.Condition)
		}
		switch n.Freshness {
		case "current", "stale", "offline", "no-sample":
		default:
			return fmt.Errorf("%s: unknown freshness %q", n.DeviceID, n.Freshness)
		}
		switch n.FailureMode {
		case "none", "battery", "wear", "reallocated", "media", "predicted", "spare", "unreadable", "omitted":
		default:
			return fmt.Errorf("%s: unknown failure_mode %q", n.DeviceID, n.FailureMode)
		}
		if n.Freshness == "no-sample" && n.Condition != "not-reported" {
			return fmt.Errorf("%s: a node with no sample has not reported condition", n.DeviceID)
		}
		if err := n.conditionMatchesMode(); err != nil {
			return err
		}
	}
	return nil
}

// conditionMatchesMode keeps the catalog's label aligned with the sample builder.
func (n node) conditionMatchesMode() error {
	switch n.FailureMode {
	case "omitted":
		if n.Condition != "not-reported" {
			return fmt.Errorf("%s: omitted condition must be not-reported", n.DeviceID)
		}
	case "unreadable":
		if n.Condition != "unknown" {
			return fmt.Errorf("%s: unreadable condition must be unknown", n.DeviceID)
		}
	case "none":
		if n.Condition != "healthy" {
			return fmt.Errorf("%s: failure_mode none must be healthy", n.DeviceID)
		}
	case "battery", "wear":
		if n.Condition != "degraded" && n.Condition != "critical" {
			return fmt.Errorf("%s: %s must be degraded or critical", n.DeviceID, n.FailureMode)
		}
	case "reallocated", "media":
		if n.Condition != "degraded" {
			return fmt.Errorf("%s: %s must be degraded", n.DeviceID, n.FailureMode)
		}
	case "predicted", "spare":
		if n.Condition != "critical" {
			return fmt.Errorf("%s: %s must be critical", n.DeviceID, n.FailureMode)
		}
	}
	if (n.FailureMode == "battery") && n.Role != "laptop" && n.Role != "field" {
		return fmt.Errorf("%s: battery wear is only seeded on laptops and field nodes", n.DeviceID)
	}
	return nil
}
