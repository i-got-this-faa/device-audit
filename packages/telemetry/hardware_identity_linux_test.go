package telemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func TestLinuxHardwareIdentity(t *testing.T) {
	root := t.TempDir()
	for name, value := range map[string]string{"class/dmi/id/product_serial": "fixture-a", "class/dmi/id/product_name": "Test", "class/nvme/nvme0/model": "NVMe SSD", "class/nvme/nvme0/serial": "fixture-b", "block/sda/device/vpd_pg80": "\x00\x80\x00\x09fixture-c", "block/sda/device/model": "Disk", "class/power_supply/BAT0/type": "Battery", "class/power_supply/BAT0/serial_number": "fixture-d"} {
		path := filepath.Join(root, name)
		if os.MkdirAll(filepath.Dir(path), 0700) != nil || os.WriteFile(path, []byte(value), 0600) != nil {
			t.Fatal("fixture")
		}
	}
	if *linuxFirmware(root).System.Serial.Value != "fixture-a" {
		t.Fatal("DMI fallback")
	}
	h, err := linuxHardwareIdentity(t.Context(), root, filepath.Join(root, "missing"))
	if err != nil || h.Validate() != nil || h.System.Serial.Reason != "not_collected" || h.System.Model != "Test" || len(h.IncompleteTypes) != 1 || h.IncompleteTypes[0] != "memory" || len(h.Components) != 3 {
		t.Fatal("unprivileged enumeration")
	}
	for i, want := range []string{"storage:nvme0", "storage:sda", "battery:BAT0"} {
		if h.Components[i].ID != want || *h.Components[i].Serial.Value != "fixture-"+string(rune('b'+i)) {
			t.Fatal("unexpected mapping")
		}
	}
}
func TestHardwareSnapshotTrust(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	data, _ := firmwareIdentity(nil).Canonical()
	if os.WriteFile(path, data, 0600) != nil || os.Symlink(path, path+".link") != nil {
		t.Fatal("fixture")
	}
	for _, bad := range []string{path + ".link", filepath.Dir(path)} {
		if _, err := readSnapshot(bad); err == nil {
			t.Fatal("accepted nonregular snapshot")
		}
	}
	_, err := readSnapshot(path)
	if (err == nil) != (os.Geteuid() == 0) {
		t.Fatal("snapshot owner")
	}
	if os.Chmod(path, 0660) != nil {
		t.Fatal("fixture")
	}
	if _, err := readSnapshot(path); err == nil {
		t.Fatal("group writable")
	}
	if os.Chmod(path, 0640) != nil || os.Truncate(path, contracts.MaxHardwareIdentityBytes+1) != nil {
		t.Fatal("fixture")
	}
	if _, err := readSnapshot(path); err == nil {
		t.Fatal("oversized")
	}
}

func TestMemorySnapshotFillsInventoryWithoutRoot(t *testing.T) {
	ram := ComponentsFromSMBIOSMemory([]SMBIOSMemoryModule{{Manufacturer: "Samsung", PartNumber: "M471A1K43DB1", MemoryType: "DDR4", SizeMiB: 8192}})[0]
	disk := contracts.ComponentV2{ID: "storage:nvme0", Type: "storage", Manufacturer: "samsung", Model: "ssd 980"}
	encode := func(c ...contracts.ComponentV2) []byte {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	modules := decodeMemorySnapshot(encode(ram))
	if len(modules) != 1 {
		t.Fatalf("modules = %+v", modules)
	}
	if got := withMemory([]contracts.ComponentV2{disk}, modules); len(got) != 2 || got[0].Type != "memory" || got[1].Type != "storage" {
		t.Fatalf("inventory = %+v", got)
	}
	// An agent that can read the table itself must not count modules twice.
	if got := withMemory([]contracts.ComponentV2{ram, disk}, modules); len(got) != 2 {
		t.Fatalf("inventory with root = %+v", got)
	}
	for name, bad := range map[string][]byte{
		"empty": nil, "null": []byte("null"), "not JSON": []byte("{"), "other type": encode(ram, disk),
	} {
		if got := decodeMemorySnapshot(bad); got != nil {
			t.Errorf("%s: modules = %+v", name, got)
		}
	}
}
