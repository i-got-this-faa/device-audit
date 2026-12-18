package telemetry

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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

func TestParseSMBIOSMemoryModulesAndComponents(t *testing.T) {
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

	devices, err := ParseSMBIOSMemoryModules(table)
	if err != nil {
		t.Fatalf("ParseSMBIOSMemoryModules: %v", err)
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
	if _, err := ParseSMBIOSMemoryModules([]byte{17, 2, 0, 0}); err == nil {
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
	// Include PCI vendor ID 0x144d (Samsung) so manufacturer resolves from trusted catalog metadata.
	write("class/nvme/nvme0/model", "MZVL2512HCJQ-00B00\n")
	write("class/nvme/nvme0/device/vendor", "0x144d\n")
	write("class/nvme/nvme0/serial", "NVME-SECRET-SERIAL-001\n")
	write("block/nvme0n1/removable", "0\n")
	write("block/nvme0n1/device/model", "MZVL2512HCJQ-00B00\n")

	// NVMe controller with unknown PCI vendor ID and non-prefix MPN leaves manufacturer empty (never guesses).
	write("class/nvme/nvme1/model", "PM9A3\n")
	write("class/nvme/nvme1/device/vendor", "0x9999\n")

	// SATA block disk with libata bus placeholder "ATA     " + Seagate model prefix.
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

	// Mode 0o000 only makes a file read-only on Windows, and root reads it anyway.
	if _, hasRAM := byID["memory:dimm-0"]; hasRAM && os.Geteuid() != 0 && runtime.GOOS != "windows" {
		t.Fatalf("unreadable DMI should leave RAM empty, got %+v", byID["memory:dimm-0"])
	}
	if _, dup := byID["storage:nvme0n1"]; dup {
		t.Fatalf("nvme0n1 should be deduplicated with nvme0: %+v", got)
	}
	nvme, ok := byID["storage:nvme0"]
	if !ok || nvme.Type != "storage" || nvme.Manufacturer != "samsung" || nvme.PartNumber != "MZVL2512HCJQ-00B00" {
		t.Fatalf("storage:nvme0 = %+v ok=%v", nvme, ok)
	}
	nvme1, ok := byID["storage:nvme1"]
	if !ok || nvme1.Type != "storage" || nvme1.Manufacturer != "" || nvme1.PartNumber != "PM9A3" {
		t.Fatalf("storage:nvme1 = %+v ok=%v (unknown PCI vendor should leave manufacturer empty)", nvme1, ok)
	}
	sda, ok := byID["storage:sda"]
	if !ok || sda.Type != "storage" || sda.Manufacturer != "seagate" || sda.PartNumber != "ST1000LM048-2E7172" {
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
	gated, err := EndpointTelemetryV2(sample, "device-1", nil, nil, nil, WithComponents(components, false))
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
	ungated, err := EndpointTelemetryV2(sample, "device-1", nil, nil, nil, WithComponents(components, true))
	if err != nil {
		t.Fatalf("ungated EndpointTelemetryV2: %v", err)
	}
	if len(ungated.Inventory.Components) != 2 || ungated.Inventory.Components[0].PartNumber != "CT16G4SFRA32A.M8FR" {
		t.Fatalf("gate=true components = %+v", ungated.Inventory.Components)
	}

	base := &contracts.InventoryV2{Manufacturer: "dell", Components: []contracts.ComponentV2{
		{ID: "cpu-0", Type: "cpu"}, {ID: "memory-0", Type: "memory"},
	}}
	combined, err := EndpointTelemetryV2(sample, "device-1", nil, nil, base, WithComponents(components, true))
	if err != nil || combined.Inventory.Manufacturer != "dell" || len(combined.Inventory.Components) != 3 || combined.Inventory.Components[2].ID != "cpu-0" || base.Components[1].ID != "memory-0" {
		t.Fatalf("combined inventory: %+v %v", combined.Inventory, err)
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
	// A failed read keeps the last good components, so the inventory does
	// not switch to the base collector's disk-N IDs and back.
	failing := false
	reader.Read = func(context.Context) ([]contracts.ComponentV2, error) {
		calls++
		if failing {
			return nil, errors.New("WMI unavailable")
		}
		return components, nil
	}
	failing = true
	now = now.Add(2 * time.Minute)
	kept, err := reader.Current(context.Background())
	if err == nil || len(kept) != 2 || kept[0].ID != components[0].ID {
		t.Fatalf("failed read = %+v, err=%v; want the last good components with the error", kept, err)
	}
	kept[0].ID = "mutated"
	if again, _ := reader.Current(context.Background()); again[0].ID != components[0].ID {
		t.Fatalf("the cached components were shared with a caller: %+v", again)
	}
	fresh := &ComponentReader{Read: reader.Read, Interval: time.Minute, Now: reader.Now}
	if none, err := fresh.Current(context.Background()); err == nil || none != nil {
		t.Fatalf("failed first read = %+v, err=%v; want nil and the error", none, err)
	}
}

func TestAdversarialSourceValuesNeverLeakIntoSerializedComponents(t *testing.T) {
	adversarial := []struct {
		raw       string
		forbidden []string
	}{
		{raw: "AB.CD.EF.01.23.45", forbidden: []string{"AB.CD.EF.01.23.45", "ab cd ef 01 23 45"}},
		{raw: "AB:CD:EF:01:23:45", forbidden: []string{"AB:CD:EF:01:23:45", "ab cd ef 01 23 45"}},
		{raw: "SN5ZX9K2", forbidden: []string{"SN5ZX9K2", "sn5zx9k2"}},
		{raw: "S/N5ZX9K2", forbidden: []string{"S/N5ZX9K2", "s n5zx9k2"}},
		{raw: "UNDEFINED-1", forbidden: []string{"UNDEFINED-1", "undefined-1", "undefined"}},
		{raw: "550E8400.E29B.41D4.A716.446655440000", forbidden: []string{"550E8400", "550e8400"}},
		{raw: "P-123.456.7890", forbidden: []string{"123.456.7890", "123 456 7890"}},
		{raw: "DESKTOP.4F2K9QZ", forbidden: []string{"4F2K9QZ", "4f2k9qz"}},
		{raw: "S.E.R.I.A.L-123", forbidden: []string{"S.E.R.I.A.L", "s e r i a l"}},
		{raw: "10DE:25A2", forbidden: []string{"10DE", "10de", "25a2"}},
	}

	var serialized []contracts.ComponentV2
	for _, tc := range adversarial {
		if c, ok := ComponentFromStorage("storage:disk-0", StorageIdentity{Vendor: "Samsung", Product: tc.raw, BusType: BusTypeNVMe}); ok {
			if c.Model != "" || c.PartNumber != "" {
				t.Fatalf("ComponentFromStorage(Product=%q) leaked model=%q part_number=%q", tc.raw, c.Model, c.PartNumber)
			}
			serialized = append(serialized, c)
		}
		if c, ok := ComponentFromStorage("storage:disk-1", StorageIdentity{Vendor: tc.raw, Product: tc.raw, BusType: BusTypeNVMe}); ok {
			t.Fatalf("ComponentFromStorage(Vendor=%q, Product=%q) should be dropped, got %+v", tc.raw, tc.raw, c)
		}
		memComps := ComponentsFromSMBIOSMemory([]SMBIOSMemoryModule{{
			Manufacturer: tc.raw,
			PartNumber:   tc.raw,
			SizeMiB:      16384,
			MemoryType:   "ddr4",
			SpeedMTs:     3200,
		}})
		for _, mc := range memComps {
			if mc.Manufacturer != "" || mc.PartNumber != "" {
				t.Fatalf("ComponentsFromSMBIOSMemory(%q) leaked mfg=%q part_number=%q", tc.raw, mc.Manufacturer, mc.PartNumber)
			}
			serialized = append(serialized, mc)
		}
	}

	rawJSON, err := json.Marshal(serialized)
	if err != nil {
		t.Fatal(err)
	}
	wire := string(rawJSON)
	for _, tc := range adversarial {
		for _, needle := range tc.forbidden {
			if strings.Contains(wire, needle) {
				t.Fatalf("serialized components leaked %q from source %q: %s", needle, tc.raw, wire)
			}
		}
	}
}

func TestMalformedFirmwareAliasingAndUnterminatedDescriptors(t *testing.T) {
	// 1. SMBIOS Type 17 where PartNumber string index aliases SerialNumber index.
	buildAliasedType17 := func(mfgIdx, serialIdx, assetIdx, partIdx byte, strs ...string) []byte {
		const length = 0x22
		formatted := make([]byte, length)
		formatted[0] = 17
		formatted[1] = length
		binary.LittleEndian.PutUint16(formatted[0x0C:0x0E], 16384)
		formatted[0x12] = 0x1A
		binary.LittleEndian.PutUint16(formatted[0x15:0x17], 3200)
		formatted[0x17] = mfgIdx
		formatted[0x18] = serialIdx
		formatted[0x19] = assetIdx
		formatted[0x1A] = partIdx
		out := append([]byte(nil), formatted...)
		for _, s := range strs {
			out = append(out, s...)
			out = append(out, 0)
		}
		out = append(out, 0)
		return append(out, smbiosEndOfTable()...)
	}

	// PartNumber aliases SerialNumber (both index 2 -> "M471A1K43DB1-CWE" masquerading as serial).
	aliasedPart := buildAliasedType17(1, 2, 3, 2, "Samsung", "M471A1K43DB1-CWE", "TAG-1")
	devs, err := ParseSMBIOSMemoryModules(aliasedPart)
	if err != nil || len(devs) != 1 {
		t.Fatalf("ParseSMBIOSMemoryModules(aliased part) = (%+v, %v)", devs, err)
	}
	if devs[0].PartNumber != "" {
		t.Fatalf("aliased PartNumber leaked serial: %q", devs[0].PartNumber)
	}
	if devs[0].Manufacturer != "Samsung" {
		t.Fatalf("non-aliased Manufacturer lost: %q", devs[0].Manufacturer)
	}

	// Manufacturer aliases AssetTag (both index 3).
	aliasedMfg := buildAliasedType17(3, 2, 3, 4, "Unused", "SER-999", "ASSET-CORP", "KVR32S22S8/16")
	devs2, err := ParseSMBIOSMemoryModules(aliasedMfg)
	if err != nil || len(devs2) != 1 {
		t.Fatalf("ParseSMBIOSMemoryModules(aliased mfg) = (%+v, %v)", devs2, err)
	}
	if devs2[0].Manufacturer != "" {
		t.Fatalf("aliased Manufacturer leaked asset tag: %q", devs2[0].Manufacturer)
	}
	if devs2[0].PartNumber != "KVR32S22S8/16" {
		t.Fatalf("non-aliased PartNumber lost: %q", devs2[0].PartNumber)
	}

	// Empty string-set missing second NUL terminator must fail.
	badEmptyStrs := make([]byte, 0x22)
	badEmptyStrs[0] = 17
	badEmptyStrs[1] = 0x22
	badEmptyStrs = append(badEmptyStrs, 0) // only one NUL instead of two
	if _, err := ParseSMBIOSMemoryModules(badEmptyStrs); err == nil {
		t.Fatal("accepted SMBIOS type 17 missing double-NUL terminator")
	}

	// 2. Malformed STORAGE_DEVICE_DESCRIPTOR fixtures.
	// 2a. ProductIdOffset == SerialNumberOffset.
	descAliasExact := storageDescriptorFixture(BusTypeNVMe, false, "SAMSUNG", "MZVL2512HCJQ-00B00", "REV1", "S64GNE0R123456")
	serialOff := binary.LittleEndian.Uint32(descAliasExact[24:28])
	binary.LittleEndian.PutUint32(descAliasExact[16:20], serialOff)
	if _, err := ParseStorageDeviceIdentity(descAliasExact); err == nil {
		t.Fatal("accepted storage descriptor where ProductIdOffset == SerialNumberOffset")
	}

	// 2b. ProductIdOffset points into the middle of SerialNumber bytes.
	descAliasMid := storageDescriptorFixture(BusTypeNVMe, false, "SAMSUNG", "MZVL2512HCJQ-00B00", "REV1", "S64GNE0R123456")
	serialOffMid := binary.LittleEndian.Uint32(descAliasMid[24:28])
	binary.LittleEndian.PutUint32(descAliasMid[16:20], serialOffMid+3)
	if _, err := ParseStorageDeviceIdentity(descAliasMid); err == nil {
		t.Fatal("accepted storage descriptor where ProductIdOffset points inside serial bytes")
	}

	// 2c. VendorIdOffset overlaps ProductRevisionOffset.
	descAliasRev := storageDescriptorFixture(BusTypeNVMe, false, "SAMSUNG", "MZVL2512HCJQ-00B00", "GXA7601Q", "S64GNE0R123456")
	revOff := binary.LittleEndian.Uint32(descAliasRev[20:24])
	binary.LittleEndian.PutUint32(descAliasRev[12:16], revOff)
	if _, err := ParseStorageDeviceIdentity(descAliasRev); err == nil {
		t.Fatal("accepted storage descriptor where VendorIdOffset == ProductRevisionOffset")
	}

	// 2d. Missing NUL terminator between ProductId and SerialNumber (runs into serial).
	bufRunIntoSerial := make([]byte, 36)
	binary.LittleEndian.PutUint32(bufRunIntoSerial[storageDescriptorBusTypeOffset:], BusTypeNVMe)
	binary.LittleEndian.PutUint32(bufRunIntoSerial[16:20], 36)
	bufRunIntoSerial = append(bufRunIntoSerial, "MZVL2512"...)
	binary.LittleEndian.PutUint32(bufRunIntoSerial[24:28], uint32(len(bufRunIntoSerial)))
	bufRunIntoSerial = append(bufRunIntoSerial, "SECRET999\x00"...)
	binary.LittleEndian.PutUint32(bufRunIntoSerial[0:4], 36)
	binary.LittleEndian.PutUint32(bufRunIntoSerial[4:8], uint32(len(bufRunIntoSerial)))
	if _, err := ParseStorageDeviceIdentity(bufRunIntoSerial); err == nil {
		t.Fatal("accepted storage descriptor where unterminated ProductId ran into SerialNumber")
	}

	// 2e. Unterminated ProductId at end of buffer.
	bufUnterm := make([]byte, 36)
	binary.LittleEndian.PutUint32(bufUnterm[storageDescriptorBusTypeOffset:], BusTypeNVMe)
	binary.LittleEndian.PutUint32(bufUnterm[16:20], 36)
	bufUnterm = append(bufUnterm, "MZVL2512HCJQ-00B00"...) // no trailing NUL
	binary.LittleEndian.PutUint32(bufUnterm[0:4], 36)
	binary.LittleEndian.PutUint32(bufUnterm[4:8], uint32(len(bufUnterm)))
	if _, err := ParseStorageDeviceIdentity(bufUnterm); err == nil {
		t.Fatal("accepted storage descriptor with unterminated ProductId")
	}

	// 2f. ProductIdOffset pointing into fixed header (< 36).
	descHeaderPtr := storageDescriptorFixture(BusTypeNVMe, false, "SAMSUNG", "MZVL2512HCJQ-00B00", "", "")
	binary.LittleEndian.PutUint32(descHeaderPtr[16:20], 8)
	if _, err := ParseStorageDeviceIdentity(descHeaderPtr); err == nil {
		t.Fatal("accepted storage descriptor with ProductIdOffset pointing into fixed header")
	}
}

func TestPaddedPlaceholdersAndMakerResolution(t *testing.T) {
	// Padded placeholder vendor values must be dropped across memory and storage.
	for _, padded := range []string{
		"  Undefined   ",
		"  UNDEFINED-1  ",
		"  Not Specified   ",
		"  NO DIMM  ",
		"  Manufacturer01  ",
		"  Generic   ",
		"  N/A   ",
		"  0x0000  ",
		"  To Be Filled By O.E.M.  ",
	} {
		if got := normalizeMemoryManufacturer(padded); got != "" {
			t.Errorf("normalizeMemoryManufacturer(%q) = %q, want empty", padded, got)
		}
		if c, ok := ComponentFromStorage("storage:disk-0", StorageIdentity{Vendor: padded, Product: padded, BusType: BusTypeNVMe}); ok {
			t.Errorf("ComponentFromStorage(Vendor=%q, Product=%q) = %+v, want dropped", padded, padded, c)
		}
	}

	// Padded valid JEDEC hex and vendor names still resolve cleanly.
	if got := normalizeMemoryManufacturer("  0x80CE  "); got != "samsung" {
		t.Fatalf("normalizeMemoryManufacturer(padded 0x80CE) = %q, want samsung", got)
	}
	if got := normalizeMemoryManufacturer("  Crucial Technology   "); got != "crucial" {
		t.Fatalf("normalizeMemoryManufacturer(padded Crucial) = %q, want crucial", got)
	}

	// Windows NVMe often leaves VendorId empty while ProductId has leading vendor + MPN.
	cWin, ok := ComponentFromStorage("storage:disk-0", StorageIdentity{
		Vendor:  "",
		Product: "SAMSUNG MZVL2512HCJQ-00B00",
		BusType: BusTypeNVMe,
	})
	if !ok || cWin.Manufacturer != "samsung" || cWin.PartNumber != "MZVL2512HCJQ-00B00" {
		t.Fatalf("Windows NVMe component = %+v ok=%v", cWin, ok)
	}

	// Linux NVMe with empty vendor and PCI vendor ID 0x1c5c (SK Hynix) resolves maker without emitting PCI ID.
	cPCI, ok := ComponentFromStorage("storage:nvme0", StorageIdentity{
		Product:     "BC711-NVMe-512G",
		PCIVendorID: "0x1c5c",
		BusType:     BusTypeNVMe,
	})
	if !ok || cPCI.Manufacturer != "sk hynix" || cPCI.PartNumber != "BC711-NVME-512G" {
		t.Fatalf("PCI-resolved NVMe component = %+v ok=%v", cPCI, ok)
	}
	if raw, _ := json.Marshal(cPCI); strings.Contains(strings.ToLower(string(raw)), "1c5c") {
		t.Fatalf("PCI vendor ID leaked onto wire: %s", raw)
	}

	// Memory DIMM with placeholder manufacturer ("Undefined") resolves maker from unambiguous MPN prefix.
	mems := ComponentsFromSMBIOSMemory([]SMBIOSMemoryModule{{
		Manufacturer: "  Undefined  ",
		PartNumber:   "CT16G4SFRA32A.M8FR",
		SizeMiB:      16384,
		MemoryType:   "ddr4",
		SpeedMTs:     3200,
	}})
	if len(mems) != 1 || mems[0].Manufacturer != "crucial" || mems[0].PartNumber != "CT16G4SFRA32A.M8FR" {
		t.Fatalf("DIMM prefix fallback = %+v", mems)
	}

	// Ambiguous MPN with no vendor or PCI metadata leaves manufacturer empty (never guesses).
	cAmb, ok := ComponentFromStorage("storage:nvme2", StorageIdentity{
		Product: "SSDPFKNU010TZ",
		BusType: BusTypeNVMe,
	})
	if !ok || cAmb.Manufacturer != "" || cAmb.PartNumber != "SSDPFKNU010TZ" {
		t.Fatalf("ambiguous NVMe component = %+v ok=%v (must not guess manufacturer)", cAmb, ok)
	}
}
