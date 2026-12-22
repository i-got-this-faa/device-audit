package telemetry

import (
	"maps"
	"os"
	"path/filepath"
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
	writeSysfs(t, root, map[string]string{"class/nvme/nvme1/transport": "pcie", "block/nvme0n1/size": "1"})
	// Namespace numbers follow the subsystem, not always the controller.
	if err := os.Symlink(filepath.Join(root, "class/nvme/nvme1"), filepath.Join(root, "block/nvme0n1/device")); err != nil {
		t.Fatal(err)
	}
	const block, drive = "/org/freedesktop/UDisks2/block_devices/nvme0n1", dbus.ObjectPath("/org/freedesktop/UDisks2/drives/x")
	objects := map[dbus.ObjectPath]map[string]map[string]dbus.Variant{
		block: {udisksBlock: {"Drive": dbus.MakeVariant(drive)}},
		drive: {udisksNVMe: {}},
	}
	if path, ok := udisksDrive(objects, root, linuxDrive{Name: "nvme1", Bus: "nvme"}); !ok || path != drive {
		t.Errorf("nvme1 = %q, %v", path, ok)
	}
	if path, ok := udisksDrive(objects, root, linuxDrive{Name: "nvme0", Bus: "nvme"}); ok {
		t.Errorf("nvme0 = %q", path)
	}
}
