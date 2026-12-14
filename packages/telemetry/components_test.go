package telemetry

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// smbiosType17Fixture builds one raw SMBIOS type 17 structure with formatted
// fields and string table, including deliberate serial and asset tag strings
// so tests can prove they are never extracted.
func smbiosType17Fixture(sizeRaw uint16, extSize uint32, memType byte, speed uint16, cfgSpeed uint16, mfg, serial, asset, part string) []byte {
	length := 0x22
	formatted := make([]byte, length)
	formatted[0] = 17
	formatted[1] = byte(length)
	binary.LittleEndian.PutUint16(formatted[0x0C:0x0E], sizeRaw)
	formatted[0x12] = memType
	binary.LittleEndian.PutUint16(formatted[0x15:0x17], speed)
	binary.LittleEndian.PutUint32(formatted[0x1C:0x20], extSize)
	binary.LittleEndian.PutUint16(formatted[0x20:0x22], cfgSpeed)

	var strs []string
	addStr := func(s string) byte {
		if s == "" {
			return 0
		}
		strs = append(strs, s)
		return byte(len(strs))
	}
	formatted[0x17] = addStr(mfg)
	formatted[0x18] = addStr(serial)
	formatted[0x19] = addStr(asset)
	formatted[0x1A] = addStr(part)

	out := append([]byte(nil), formatted...)
	if len(strs) == 0 {
		out = append(out, 0, 0)
	} else {
		for _, s := range strs {
			out = append(out, s...)
			out = append(out, 0)
		}
		out = append(out, 0)
	}
	return out
}

func smbiosEndOfTable() []byte {
	return []byte{127, 4, 0, 0, 0, 0}
}

func TestParseSMBIOSMemoryDevicesAndComponents(t *testing.T) {
	var table []byte
	// Populated DDR4 16 GiB slot with dot MPN and forbidden serial/asset strings.
	table = append(table, smbiosType17Fixture(16384, 0, 0x1A, 3200, 3200, "Crucial Technology", "SER-SECRET-9999", "ASSET-TAG-8888", "CT16G4SFRA32A.M8FR")...)
	// Empty slot (sizeRaw == 0) must be skipped even with strings present.
	table = append(table, smbiosType17Fixture(0, 0, 0x1A, 0, 0, "Empty", "SER-EMPTY", "ASSET-EMPTY", "KVR32S22S8/16")...)
	// Populated DDR5 64 GiB slot using extended size (0x7FFF), JEDEC maker hex 80CE (Samsung), slash MPN, speed from configured speed.
	table = append(table, smbiosType17Fixture(0x7FFF, 65536, 0x22, 0, 5600, "80CE", "DEADBEEF00112233", "TAG-2", "KVR32S22S8/16")...)
	// Populated slot whose PartNumber is a dotted MAC bypass: part_number must be rejected while manufacturer/model remain valid.
	table = append(table, smbiosType17Fixture(8192, 0, 0x1A, 2666, 0, "SK Hynix", "SER-3", "ASSET-3", "AB.CD.EF.01.23.45")...)
	table = append(table, smbiosEndOfTable()...)

	devices, err := ParseSMBIOSMemoryDevices(table)
	if err != nil {
		t.Fatalf("ParseSMBIOSMemoryDevices: %v", err)
	}
	if len(devices) != 3 {
		t.Fatalf("got %d devices, want 3: %+v", len(devices), devices)
	}
	if devices[0].SizeMiB != 16384 || devices[0].MemoryType != "ddr4" || devices[0].SpeedMTs != 3200 || devices[0].PartNumber != "CT16G4SFRA32A.M8FR" {
		t.Fatalf("device[0] = %+v", devices[0])
	}
	if devices[1].SizeMiB != 65536 || devices[1].MemoryType != "ddr5" || devices[1].SpeedMTs != 5600 || devices[1].PartNumber != "KVR32S22S8/16" {
		t.Fatalf("device[1] = %+v", devices[1])
	}
	if devices[2].SizeMiB != 8192 || devices[2].MemoryType != "ddr4" || devices[2].SpeedMTs != 2666 {
		t.Fatalf("device[2] = %+v", devices[2])
	}

	components := ComponentsFromSMBIOSMemory(devices)
	if len(components) != 3 {
		t.Fatalf("got %d components, want 3: %+v", len(components), components)
	}
	if components[0].ID != "memory:dimm-0" || components[0].Type != "memory" ||
		components[0].Manufacturer != "crucial" || components[0].Model != "ddr4 16384 mib 3200 mts" ||
		components[0].PartNumber != "CT16G4SFRA32A.M8FR" {
		t.Fatalf("component[0] = %+v", components[0])
	}
	if components[1].Manufacturer != "samsung" || components[1].Model != "ddr5 65536 mib 5600 mts" ||
		components[1].PartNumber != "KVR32S22S8/16" {
		t.Fatalf("component[1] = %+v", components[1])
	}
	if components[2].Manufacturer != "sk hynix" || components[2].Model != "ddr4 8192 mib 2666 mts" ||
		components[2].PartNumber != "" {
		t.Fatalf("component[2] = %+v (expected empty part_number for dotted MAC bypass)", components[2])
	}

	// Verify no serial or asset tag string ever appears in serialized JSON.
	raw, err := json.Marshal(components)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SER-SECRET-9999", "ASSET-TAG-8888", "DEADBEEF00112233", "TAG-2", "AB.CD.EF.01.23.45"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("serialized memory components leaked %q: %s", secret, raw)
		}
	}

	// Malformed SMBIOS table must fail.
	if _, err := ParseSMBIOSMemoryDevices([]byte{17, 2, 0, 0}); err == nil {
		t.Fatal("accepted truncated SMBIOS table")
	}
}

func storageDescriptorFixture(bus uint32, removable bool, vendor, product, revision, serial string) []byte {
	const headerLen = 36
	buf := make([]byte, headerLen)
	if removable {
		buf[10] = 1
	}
	binary.LittleEndian.PutUint32(buf[storageDescriptorBusTypeOffset:], bus)
	addStr := func(offsetField int, s string) {
		if s == "" {
			return
		}
		binary.LittleEndian.PutUint32(buf[offsetField:], uint32(len(buf)))
		buf = append(buf, s...)
		buf = append(buf, 0)
	}
	addStr(12, vendor)
	addStr(16, product)
	addStr(20, revision)
	addStr(24, serial)
	binary.LittleEndian.PutUint32(buf[0:4], headerLen)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(len(buf)))
	return buf
}

func TestParseStorageDeviceIdentityAndComponents(t *testing.T) {
	// Pure MPN ProductId with serial present in buffer.
	desc := storageDescriptorFixture(BusTypeNVMe, false, "SAMSUNG", "MZVL2512HCJQ-00B00", "GXA7601Q", "S64GNE0R123456")
	id, err := ParseStorageDeviceIdentity(desc)
	if err != nil {
		t.Fatalf("ParseStorageDeviceIdentity: %v", err)
	}
	if id.Vendor != "SAMSUNG" || id.Product != "MZVL2512HCJQ-00B00" || id.BusType != BusTypeNVMe || id.Removable {
		t.Fatalf("identity = %+v", id)
	}
	c, ok := ComponentFromStorage("storage:disk-0", id)
	if !ok {
		t.Fatal("expected valid storage component")
	}
	if c.Manufacturer != "samsung" || c.PartNumber != "MZVL2512HCJQ-00B00" {
		t.Fatalf("component = %+v", c)
	}
	if raw, _ := json.Marshal(c); strings.Contains(string(raw), "S64GNE0R123456") || strings.Contains(string(raw), "GXA7601Q") {
		t.Fatalf("storage component leaked serial or revision: %s", raw)
	}

	// Vendor-prefixed MPN ProductId strips exact vendor prefix.
	prefixed := storageDescriptorFixture(BusTypeNVMe, false, "KINGSTON", "KINGSTON OM8PGP4512Q-A0", "", "SER-99")
	id2, err := ParseStorageDeviceIdentity(prefixed)
	if err != nil {
		t.Fatal(err)
	}
	c2, ok := ComponentFromStorage("storage:disk-1", id2)
	if !ok || c2.Manufacturer != "kingston" || c2.PartNumber != "OM8PGP4512Q-A0" {
		t.Fatalf("vendor-prefixed component = %+v ok=%v", c2, ok)
	}

	// Multi-word marketing product name must NOT guess a part_number, only populate model.
	marketing := storageDescriptorFixture(BusTypeNVMe, false, "Samsung", "Samsung SSD 980 PRO 1TB", "", "SER-100")
	id3, err := ParseStorageDeviceIdentity(marketing)
	if err != nil {
		t.Fatal(err)
	}
	c3, ok := ComponentFromStorage("storage:disk-2", id3)
	if !ok || c3.PartNumber != "" || c3.Manufacturer != "samsung" || c3.Model != "ssd 980 pro 1tb" {
		t.Fatalf("marketing storage component = %+v ok=%v", c3, ok)
	}

	// USB and removable drives are skipped.
	usb := storageDescriptorFixture(BusTypeUSB, false, "SanDisk", "CZ880-128G", "", "SER-USB")
	if idUSB, err := ParseStorageDeviceIdentity(usb); err != nil {
		t.Fatal(err)
	} else if _, ok := ComponentFromStorage("storage:disk-3", idUSB); ok {
		t.Fatal("USB drive should be skipped")
	}
	rem := storageDescriptorFixture(BusTypeSATA, true, "Generic", "SD-CARD-1", "", "SER-REM")
	if idRem, err := ParseStorageDeviceIdentity(rem); err != nil {
		t.Fatal(err)
	} else if _, ok := ComponentFromStorage("storage:disk-4", idRem); ok {
		t.Fatal("removable drive should be skipped")
	}
}

func TestBatteryAndGPUNeverPopulatePartNumber(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	bat, ok := ComponentFromBattery("battery:0", "HP", "WK04070XL", 2024, now)
	if !ok {
		t.Fatal("expected battery component")
	}
	if bat.PartNumber != "" {
		t.Fatalf("battery must never populate part_number, got %q", bat.PartNumber)
	}
	if bat.Manufacturer != "hp" || bat.Model != "wk04070xl" || bat.ManufactureYear != 2024 {
		t.Fatalf("battery = %+v", bat)
	}

	gpu, ok := ComponentFromGPU("gpu:0", "NVIDIA GeForce RTX 3050 Laptop GPU")
	if !ok {
		t.Fatal("expected GPU component")
	}
	if gpu.PartNumber != "" {
		t.Fatalf("GPU must never populate part_number, got %q", gpu.PartNumber)
	}
	if gpu.Manufacturer != "nvidia" || gpu.Model != "geforce rtx 3050 laptop gpu" {
		t.Fatalf("gpu = %+v", gpu)
	}

	if _, ok := ComponentFromGPU("gpu:1", "Microsoft Basic Display Adapter"); ok {
		t.Fatal("Microsoft Basic Display Adapter should be skipped")
	}
}

func TestCollectLinuxComponentsFakeRoot(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate root-only/unreadable DMI table: RAM must stay empty without error.
	dmiPath := filepath.Join(root, "firmware", "dmi", "tables", "DMI")
	if err := os.MkdirAll(filepath.Dir(dmiPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dmiPath, smbiosType17Fixture(16384, 0, 0x1A, 3200, 3200, "Samsung", "SER", "TAG", "M471A2K43DB1-CWE"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dmiPath, 0o644) })

	// NVMe controller + matching block namespace (must deduplicate to one storage:nvme0 entry).
	write("class/nvme/nvme0/model", "MZVL2512HCJQ-00B00\n")
	write("class/nvme/nvme0/serial", "NVME-SECRET-SERIAL-001\n")
	write("block/nvme0n1/removable", "0\n")
	write("block/nvme0n1/device/model", "MZVL2512HCJQ-00B00\n")

	// SATA block disk with vendor + model.
	write("block/sda/removable", "0\n")
	write("block/sda/device/vendor", "ATA     \n")
	write("block/sda/device/model", "ST1000LM048-2E7172\n")
	write("block/sda/device/serial", "SATA-SECRET-SERIAL-002\n")

	// Removable block device and loop device must be skipped.
	write("block/sdb/removable", "1\n")
	write("block/sdb/device/vendor", "SanDisk\n")
	write("block/sdb/device/model", "CZ880-128G\n")
	write("block/loop0/device/model", "LOOP-123\n")

	// System battery (must NOT populate part_number and must NOT read serial_number).
	write("class/power_supply/BAT0/type", "Battery\n")
	write("class/power_supply/BAT0/scope", "System\n")
	write("class/power_supply/BAT0/manufacturer", "Sunwoda\n")
	write("class/power_supply/BAT0/model_name", "L21D4PC0\n")
	write("class/power_supply/BAT0/serial_number", "BAT-SECRET-9999\n")

	// Mains adapter and peripheral mouse battery must be skipped.
	write("class/power_supply/AC/type", "Mains\n")
	write("class/power_supply/AC/manufacturer", "Delta\n")
	write("class/power_supply/hidpp_battery_0/type", "Battery\n")
	write("class/power_supply/hidpp_battery_0/scope", "Device\n")
	write("class/power_supply/hidpp_battery_0/manufacturer", "Logitech\n")
	write("class/power_supply/hidpp_battery_0/model_name", "MX Master 3\n")

	got := CollectLinuxComponents(root)
	byID := map[string]contracts.ComponentV2{}
	for _, c := range got {
		byID[c.ID] = c
	}

	if _, hasRAM := byID["memory:dimm-0"]; hasRAM && os.Geteuid() != 0 {
		t.Fatalf("unreadable DMI should leave RAM empty, got %+v", byID["memory:dimm-0"])
	}
	if _, dup := byID["storage:nvme0n1"]; dup {
		t.Fatalf("nvme0n1 should be deduplicated with nvme0: %+v", got)
	}
	nvme, ok := byID["storage:nvme0"]
	if !ok || nvme.Type != "storage" || nvme.PartNumber != "MZVL2512HCJQ-00B00" {
		t.Fatalf("storage:nvme0 = %+v ok=%v", nvme, ok)
	}
	sda, ok := byID["storage:sda"]
	if !ok || sda.Type != "storage" || sda.Manufacturer != "ata" || sda.PartNumber != "ST1000LM048-2E7172" {
		t.Fatalf("storage:sda = %+v ok=%v", sda, ok)
	}
	bat, ok := byID["battery:BAT0"]
	if !ok || bat.Type != "battery" || bat.Manufacturer != "sunwoda" || bat.Model != "l21d4pc0" || bat.PartNumber != "" {
		t.Fatalf("battery:BAT0 = %+v ok=%v", bat, ok)
	}
	if _, ok := byID["storage:sdb"]; ok {
		t.Fatal("removable sdb must be skipped")
	}
	if _, ok := byID["storage:loop0"]; ok {
		t.Fatal("virtual loop0 must be skipped")
	}
	if _, ok := byID["battery:hidpp_battery_0"]; ok {
		t.Fatal("device-scoped peripheral battery must be skipped")
	}

	raw, _ := json.Marshal(got)
	for _, secret := range []string{"NVME-SECRET-SERIAL-001", "SATA-SECRET-SERIAL-002", "BAT-SECRET-9999"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("Linux sysfs collector leaked %q: %s", secret, raw)
		}
	}
}

func TestEndpointTelemetryV2ComponentCapabilityGate(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	sample := SensorSample{
		CollectedAt: now,
		Sources: []SourceResult{
			{Source: SensorCPU, Readings: []SensorReading{{Metric: MetricCPUUtilization, Unit: UnitPercent, Value: f64(33.5)}}},
			{Source: SensorBattery, Readings: []SensorReading{{Metric: MetricBatteryCharge, Unit: UnitPercent, MissingReason: ReasonNotApplicable}}},
		},
	}
	components := []contracts.ComponentV2{
		{ID: "memory:dimm-0", Type: "memory", Manufacturer: "crucial", Model: "ddr4 16384 mib 3200 mts", PartNumber: "CT16G4SFRA32A.M8FR"},
		{ID: "storage:disk-0", Type: "storage", Manufacturer: "samsung", PartNumber: "MZVL2512HCJQ-00B00"},
	}

	// Gate off: emits empty Components slice (exact pre-WP6 payload) and preserves nullable metrics/units.
	gated, err := EndpointTelemetryV2(sample, "device-1", nil, nil, WithComponents(components, false))
	if err != nil {
		t.Fatalf("gated EndpointTelemetryV2: %v", err)
	}
	if len(gated.Inventory.Components) != 0 {
		t.Fatalf("gate=false emitted %d components, want 0", len(gated.Inventory.Components))
	}
	if gated.Metrics.BatteryPercent == nil || gated.Metrics.BatteryPercent.Value != nil ||
		gated.Metrics.BatteryPercent.Unit != "percent" || gated.Metrics.BatteryPercent.MissingReason != "not_applicable" {
		t.Fatalf("nullable metric altered: %+v", gated.Metrics.BatteryPercent)
	}
	wireGated, err := json.Marshal(gated)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wireGated), "part_number") {
		t.Fatalf("gate=false wire payload contains part_number: %s", wireGated)
	}

	// Gate on: emits validated components with part_number.
	ungated, err := EndpointTelemetryV2(sample, "device-1", nil, nil, WithComponents(components, true))
	if err != nil {
		t.Fatalf("ungated EndpointTelemetryV2: %v", err)
	}
	if len(ungated.Inventory.Components) != 2 || ungated.Inventory.Components[0].PartNumber != "CT16G4SFRA32A.M8FR" {
		t.Fatalf("gate=true components = %+v", ungated.Inventory.Components)
	}

	// ComponentReader caches results within its interval.
	calls := 0
	reader := &ComponentReader{
		Read: func(context.Context) ([]contracts.ComponentV2, error) {
			calls++
			return components, nil
		},
		Interval: time.Minute,
		Now:      func() time.Time { return now },
	}
	first, err := reader.Current(context.Background())
	if err != nil || len(first) != 2 {
		t.Fatalf("first read = %+v, err=%v", first, err)
	}
	second, err := reader.Current(context.Background())
	if err != nil || len(second) != 2 || calls != 1 {
		t.Fatalf("expected cached read, calls=%d, second=%+v, err=%v", calls, second, err)
	}
}
