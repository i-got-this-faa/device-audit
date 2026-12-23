package telemetry

import (
	"maps"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestUdisksNVMeHealth(t *testing.T) {
	now := time.Unix(1_797_928_587, 0)
	properties := map[string]dbus.Variant{
		"SmartUpdated": dbus.MakeVariant(uint64(1_797_928_083)), "SmartTemperature": dbus.MakeVariant(uint16(304)),
		"SmartPowerOnHours": dbus.MakeVariant(uint64(7035)), "SmartCriticalWarning": dbus.MakeVariant([]string{"spare", "readonly"}),
	}
	attributes := map[string]dbus.Variant{
		"avail_spare": dbus.MakeVariant(uint8(100)), "spare_thresh": dbus.MakeVariant(uint8(5)), "percent_used": dbus.MakeVariant(uint8(17)),
		"unsafe_shutdowns": dbus.MakeVariant(uint64(540)), "media_errors": dbus.MakeVariant(uint64(3)), "num_err_log_entries": dbus.MakeVariant(uint64(6884)),
		"warning_temp_time": dbus.MakeVariant(uint32(1)), "critical_temp_time": dbus.MakeVariant(uint32(2)),
	}
	want := NVMeHealth{CriticalWarning: 0b1001, CompositeKelvin: 304, AvailableSpare: 100, AvailableSpareThresh: 5, PercentageUsed: 17,
		PowerOnHours: Uint128{Lo: 7035}, UnsafeShutdowns: Uint128{Lo: 540}, MediaErrors: Uint128{Lo: 3}, ErrorLogEntries: Uint128{Lo: 6884},
		WarningTempMinutes: 1, CriticalTempMinutes: 2}
	if h, ok := udisksNVMeHealth(properties, attributes, now); !ok || h != want {
		t.Fatalf("health = %+v, %v", h, ok)
	}

	// None of these may read as a healthy drive.
	if _, ok := udisksNVMeHealth(properties, attributes, now.Add(4*time.Hour)); ok {
		t.Error("accepted a stale reading")
	}
	if _, ok := udisksNVMeHealth(properties, attributes, now.Add(-time.Hour)); ok {
		t.Error("accepted a reading from the future")
	}
	missing := maps.Clone(attributes)
	delete(missing, "media_errors")
	if _, ok := udisksNVMeHealth(properties, missing, now); ok {
		t.Error("accepted a missing counter")
	}
	unknown := maps.Clone(properties)
	unknown["SmartCriticalWarning"] = dbus.MakeVariant([]string{"new_warning"})
	if _, ok := udisksNVMeHealth(unknown, attributes, now); ok {
		t.Error("dropped an unknown warning")
	}
}

func TestUdisksDriveMatchesTheController(t *testing.T) {
	root := t.TempDir()
	writeSysfs(t, root, map[string]string{"class/nvme/nvme0/serial": "S1      ", "class/nvme/nvme1/serial": "S2", "class/nvme/nvme2/serial": ""})
	drive := func(serial string) map[string]map[string]dbus.Variant {
		return map[string]map[string]dbus.Variant{udisksDrive: {"Serial": dbus.MakeVariant(serial)}, udisksNVMe: {}}
	}
	objects := map[dbus.ObjectPath]map[string]map[string]dbus.Variant{
		"/a": drive("S1"), "/b": drive("S2"), "/c": drive("S2"), "/d": drive(""),
		// A SATA disk has no NVMe interface.
		"/e": {udisksDrive: {"Serial": dbus.MakeVariant("S1")}},
	}
	if path, ok := udisksNVMeDrive(objects, root, linuxDrive{Name: "nvme0", Bus: "nvme"}); !ok || path != "/a" {
		t.Errorf("nvme0 = %q, %v", path, ok)
	}
	for _, name := range []string{"nvme1", "nvme2", "nvme3"} {
		if path, ok := udisksNVMeDrive(objects, root, linuxDrive{Name: name, Bus: "nvme"}); ok {
			t.Errorf("%s matched %q without a unique serial number", name, path)
		}
	}
}
