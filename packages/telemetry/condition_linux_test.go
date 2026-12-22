package telemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// writeSysfs lays out attribute files under a fake /sys.
func writeSysfs(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, value := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLinuxBatteryWear(t *testing.T) {
	root := t.TempDir()
	writeSysfs(t, root, map[string]string{
		"class/power_supply/AC0/type": "Mains",
		// Energy in microwatt-hours.
		"class/power_supply/BAT0/type": "Battery", "class/power_supply/BAT0/energy_full_design": "63041000",
		"class/power_supply/BAT0/energy_full": "54639000", "class/power_supply/BAT0/cycle_count": "207",
		// Charge in microampere-hours, and cycles not counted.
		"class/power_supply/BAT1/type": "Battery", "class/power_supply/BAT1/charge_full_design": "4000000",
		"class/power_supply/BAT1/charge_full": "3000000", "class/power_supply/BAT1/voltage_min_design": "11500000",
		"class/power_supply/BAT1/cycle_count": "0",
		// A wireless mouse and an empty bay are not system batteries.
		"class/power_supply/hidpp_battery_0/type": "Battery", "class/power_supply/hidpp_battery_0/scope": "Device",
		"class/power_supply/BAT2/type": "Battery", "class/power_supply/BAT2/present": "0",
	})
	c, err := linuxCondition(root, nil)
	if err != nil || len(c.Batteries) != 2 {
		t.Fatalf("batteries = %+v, %v", c, err)
	}
	energy, charge := c.Batteries[0], c.Batteries[1]
	if energy.ID != "battery:BAT0" || *energy.DesignCapacity.Value != 63041 || *energy.FullChargeCapacity.Value != 54639 || *energy.CycleCount.Value != 207 {
		t.Errorf("energy battery = %+v", energy)
	}
	if *charge.DesignCapacity.Value != 46000 || *charge.FullChargeCapacity.Value != 34500 || charge.CycleCount.MissingReason != ReasonSensorUnavailable {
		t.Errorf("charge battery = %+v", charge)
	}
}

func TestLinuxDriveHealthComesFromTheRootSnapshot(t *testing.T) {
	root := t.TempDir()
	writeSysfs(t, root, map[string]string{
		"class/nvme/nvme0/transport": "pcie",
		"block/sda/device/vendor":    "ATA     ", "block/sda/queue/rotational": "1",
		// Not internal drives.
		"class/nvme/nvme1/transport": "tcp",
		"block/sdb/device/vendor":    "SanDisk", "block/dm-0/size": "1", "block/nvme0n1/size": "1",
		"devices/usb1/sdc/device/vendor": "ATA",
	})
	if err := os.Symlink(filepath.Join(root, "devices/usb1/sdc"), filepath.Join(root, "block/sdc")); err != nil {
		t.Fatal(err)
	}
	drives := linuxDrives(root)
	if len(drives) != 2 || drives[0] != (linuxDrive{"storage:nvme0", "nvme0", "nvme", "ssd"}) || drives[1] != (linuxDrive{"storage:sda", "sda", "sata", "hdd"}) {
		t.Fatalf("drives = %+v", drives)
	}
	// Without a snapshot the drives are listed, and never look healthy.
	c, err := linuxCondition(root, nil)
	if err != nil || len(c.Storage) != 2 || c.Storage[0].PercentageUsed.MissingReason != ReasonPermissionDenied || c.Storage[1].FailurePredicted.MissingReason != ReasonPermissionDenied {
		t.Fatalf("without snapshot = %+v, %v", c, err)
	}

	nvme := drives[0].condition()
	NVMeHealth{PercentageUsed: 7, CompositeKelvin: 310}.apply(&nvme)
	snapshot, err := json.Marshal([]contracts.StorageConditionV1{nvme})
	if err != nil {
		t.Fatal(err)
	}
	c, err = linuxCondition(root, decodeStorageHealth(snapshot))
	if err != nil || *c.Storage[0].PercentageUsed.Value != 7 || c.Storage[1].ReallocatedSectors.MissingReason != ReasonPermissionDenied {
		t.Fatalf("with snapshot = %+v, %v", c, err)
	}
	for _, bad := range []string{"", "null", "{", `[{"id":"storage:nvme0","media_type":"ssd","bus_type":"floppy"}]`} {
		if got := decodeStorageHealth([]byte(bad)); got != nil {
			t.Errorf("snapshot %q = %+v", bad, got)
		}
	}
	// A refresh that stopped hours ago must not keep an old "healthy" alive.
	path := filepath.Join(t.TempDir(), "storage.json")
	if err := os.WriteFile(path, snapshot, 0o640); err != nil {
		t.Fatal(err)
	}
	if got := readStorageHealth(path, time.Now().Add(4*time.Hour)); got != nil {
		t.Errorf("stale snapshot = %+v", got)
	}
}

func TestATASMARTReplies(t *testing.T) {
	descriptor := func(mid, high byte) []byte {
		b := make([]byte, 32)
		b[0], b[7], b[8], b[9], b[17], b[19] = 0x72, 14, 0x09, 12, mid, high
		return b
	}
	fixed := func(mid, high byte) []byte {
		b := make([]byte, 32)
		b[0], b[10], b[11] = 0x70, mid, high
		return b
	}
	for name, tc := range map[string]struct {
		sense         []byte
		failing, fail bool
	}{
		"healthy descriptor": {descriptor(0x4F, 0xC2), false, false},
		"failing descriptor": {descriptor(0xF4, 0x2C), true, false},
		"healthy fixed":      {fixed(0x4F, 0xC2), false, false},
		"failing fixed":      {fixed(0xF4, 0x2C), true, false},
		"no registers":       {make([]byte, 32), false, true},
	} {
		failing, err := smartFailing(tc.sense)
		if failing != tc.failing || (err != nil) != tc.fail {
			t.Errorf("%s: failing=%v err=%v", name, failing, err)
		}
	}
	table := make([]byte, 512)
	if smartChecksumOK(table) {
		t.Error("an empty SMART table passed")
	}
	table[2], table[511] = 5, 256-5
	if !smartChecksumOK(table) {
		t.Error("a valid SMART table failed")
	}
	table[7]++
	if smartChecksumOK(table) {
		t.Error("a corrupt SMART table passed")
	}
}
