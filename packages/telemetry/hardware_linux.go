//go:build linux

package telemetry

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// readSMBIOS reads the world-readable DMI attributes and internal panel EDID.
// The serial number and UUID attributes are root-only and are never read.
func readSMBIOS() (SMBIOSSystem, error) {
	field := func(name string) string {
		data, err := os.ReadFile("/sys/class/dmi/id/" + name)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(data))
	}
	system := SMBIOSSystem{Manufacturer: field("sys_vendor"), Product: field("product_name"),
		Version: field("product_version"), BIOSDate: field("bios_date")}
	system.Chassis, _ = strconv.Atoi(field("chassis_type"))
	// Internal panels only: an external monitor's date says nothing about the machine.
	for _, pattern := range []string{"card*-eDP-*", "card*-LVDS-*", "card*-DSI-*"} {
		paths, _ := filepath.Glob("/sys/class/drm/" + pattern + "/edid")
		for _, path := range paths {
			data, _ := os.ReadFile(path)
			system.ComponentYear = buildYear(time.Now(), system.ComponentYear, EDIDYear(data))
		}
	}
	if system == (SMBIOSSystem{}) {
		return system, errors.New("no DMI attributes")
	}
	return system, nil
}
