//go:build linux

package telemetry

import (
	"context"
	"os"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// PlatformInventory reads the world-readable DMI profile and cpu-0 from the
// first /proc/cpuinfo "model name". The root-only DMI serial and UUID
// attributes are never read, and no other component is reported on Linux.
func PlatformInventory(context.Context) (*contracts.InventoryV2, error) {
	var profile *contracts.HardwareProfileV1
	if system, err := readSMBIOS(); err == nil {
		profile = ProfileFromSMBIOS(system, time.Now())
	}
	var components []contracts.ComponentV2
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		if model := CPUInfoModel(f); model != "" {
			components = append(components, contracts.ComponentV2{ID: "cpu-0", Type: ComponentCPU, Model: model})
		}
		f.Close()
	}
	return InventoryFromHardware(profile, components), nil
}
