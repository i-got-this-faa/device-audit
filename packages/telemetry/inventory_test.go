package telemetry

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// smbiosAt builds one structure of length bytes whose formatted area is
// addressed by specification offsets (header included), followed by strs.
func smbiosAt(kind byte, length int, fields map[int][]byte, strs ...string) []byte {
	formatted := make([]byte, length-4)
	for at, value := range fields {
		copy(formatted[at-4:], value)
	}
	return smbiosBytes(kind, formatted, strs...)
}

func word(v uint16) []byte  { return binary.LittleEndian.AppendUint16(nil, v) }
func dword(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func TestParseSMBIOSComponentsReadsProcessorsAndMemory(t *testing.T) {
	var table []byte
	// Populated socket: version string 2 at 0x10; serial (0x20) and asset tag
	// (0x21) strings exist in the table but are never read.
	table = append(table, smbiosAt(4, 0x2A, map[int][]byte{0x10: {2}, 0x18: {0x41}, 0x20: {3}, 0x21: {4}},
		"CPU0", "Intel(R) Core(TM) i7-14650HX", "SERIAL-123", "ASSET-9")...)
	// Empty socket.
	table = append(table, smbiosAt(4, 0x2A, map[int][]byte{0x10: {1}, 0x18: {0x00}}, "Unpopulated")...)
	// 16 GB DDR5 SODIMM: rated 5600, configured 5200 wins.
	table = append(table, smbiosAt(17, 0x28, map[int][]byte{0x0C: word(16384), 0x0E: {0x0D}, 0x12: {0x22}, 0x15: word(5600), 0x20: word(5200)})...)
	// Empty slot.
	table = append(table, smbiosAt(17, 0x28, map[int][]byte{0x0C: word(0)})...)
	// 64 GB through the extended size, DDR4 DIMM, extended rated speed.
	table = append(table, smbiosAt(17, 0x5C, map[int][]byte{0x0C: word(0x7FFF), 0x0E: {0x09}, 0x12: {0x1A}, 0x15: word(0xFFFF), 0x1C: dword(65536), 0x54: dword(3200)})...)
	// 512 KB in KB units, unknown type, soldered.
	table = append(table, smbiosAt(17, 0x15, map[int][]byte{0x0C: word(0x8000 | 512), 0x0E: {0x0B}, 0x12: {0x02}})...)
	// Unknown size; structure too short for the speed fields.
	table = append(table, smbiosAt(17, 0x13, map[int][]byte{0x0C: word(0xFFFF), 0x12: {0x23}})...)
	table = append(table, smbiosBytes(127, nil)...)

	parts, err := ParseSMBIOSComponents(table)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts.Processors) != 1 || parts.Processors[0].Version != "Intel(R) Core(TM) i7-14650HX" {
		t.Fatalf("processors = %+v", parts.Processors)
	}
	wantMemory := []SMBIOSMemoryDevice{
		{SizeKB: 16 << 20, FormFactor: 0x0D, MemoryType: 0x22, SpeedMTs: 5200},
		{SizeKB: 64 << 20, FormFactor: 0x09, MemoryType: 0x1A, SpeedMTs: 3200},
		{SizeKB: 512, FormFactor: 0x0B, MemoryType: 0x02},
		{MemoryType: 0x23},
	}
	if fmt.Sprint(parts.Memory) != fmt.Sprint(wantMemory) {
		t.Fatalf("memory = %+v, want %+v", parts.Memory, wantMemory)
	}
	components := ComponentsFromSMBIOS(parts)
	want := []contracts.ComponentV2{
		{ID: "cpu-0", Type: "cpu", Model: "Intel Core i7-14650HX"},
		{ID: "memory-0", Type: "memory", Model: "16 GB DDR5-5200 SODIMM"},
		{ID: "memory-1", Type: "memory", Model: "64 GB DDR4-3200 DIMM"},
		{ID: "memory-2", Type: "memory", Model: "512 KB on-board"},
		{ID: "memory-3", Type: "memory", Model: "LPDDR5"},
	}
	if fmt.Sprint(components) != fmt.Sprint(want) {
		t.Fatalf("components = %+v, want %+v", components, want)
	}
	for _, c := range components {
		if strings.Contains(c.Model, "SERIAL") || strings.Contains(c.Model, "ASSET") {
			t.Fatalf("identifier leaked into %+v", c)
		}
	}
}

func TestParseSMBIOSComponentsKeepsStructuresBeforeAMalformedOne(t *testing.T) {
	table := smbiosAt(4, 0x1A, map[int][]byte{0x10: {1}, 0x18: {0x41}}, "AMD Ryzen 7 8845HS")
	table = append(table, 17, 0x40, 0, 0) // claims more bytes than remain
	parts, err := ParseSMBIOSComponents(table)
	if err == nil {
		t.Fatal("malformed table parsed without error")
	}
	if len(parts.Processors) != 1 || parts.Processors[0].Version != "AMD Ryzen 7 8845HS" {
		t.Fatalf("processors = %+v", parts.Processors)
	}
	// A processor structure too short for the status byte is not reported.
	short, err := ParseSMBIOSComponents(append(smbiosAt(4, 0x12, map[int][]byte{0x10: {1}}, "Short"), smbiosBytes(127, nil)...))
	if err != nil || len(short.Processors) != 0 {
		t.Fatalf("short processor = %+v err=%v", short, err)
	}
}

func TestComponentAndCPUModelTidyText(t *testing.T) {
	for raw, want := range map[string]string{
		"  Intel(R)  Core(TM)\ti5-1135G7  ": "Intel Core i5-1135G7",
		"AMD Ryzen(tm) 7 PRO 7840U":         "AMD Ryzen 7 PRO 7840U",
		"To Be Filled By O.E.M.":            "",
		"":                                  "",
	} {
		if got := CPUModel(raw); got != want {
			t.Fatalf("CPUModel(%q) = %q, want %q", raw, got, want)
		}
	}
	long := strings.Repeat("x", 200)
	if got := ComponentModel(long); len([]rune(got)) != 128 {
		t.Fatalf("model not cut to 128 runes: %d", len([]rune(got)))
	}
	if got := ComponentModel("NVIDIA\x00 GeForce\x7f RTX 4060"); got != "NVIDIA GeForce RTX 4060" {
		t.Fatalf("control characters kept: %q", got)
	}
}

func TestPnPComponentsKeepsPhysicalDevices(t *testing.T) {
	gpus := PnPComponents([]PnPDevice{
		{Description: "Microsoft Basic Display Adapter", Enumerator: "ROOT"},
		{Description: "NVIDIA GeForce RTX 4060 Laptop GPU", Enumerator: "PCI"},
		{Description: "", Enumerator: "PCI"},
		{Description: "AMD Radeon(TM) Graphics", Enumerator: "pci"},
	}, ComponentGPU, "gpu", "PCI")
	want := []contracts.ComponentV2{
		{ID: "gpu-0", Type: "gpu", Model: "NVIDIA GeForce RTX 4060 Laptop GPU"},
		{ID: "gpu-1", Type: "gpu", Model: "AMD Radeon(TM) Graphics"},
	}
	if fmt.Sprint(gpus) != fmt.Sprint(want) {
		t.Fatalf("gpus = %+v", gpus)
	}
	nics := PnPComponents([]PnPDevice{
		{Description: "WAN Miniport (IP)", Enumerator: "SWD"},
		{Description: "Realtek Gaming 2.5GbE Family Controller", Enumerator: "PCI"},
		{Description: "ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter", Enumerator: "USB"},
	}, ComponentNetwork, "network", "PCI", "USB")
	if len(nics) != 2 || nics[1].ID != "network-1" || nics[1].Model != "ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter" {
		t.Fatalf("nics = %+v", nics)
	}
}

// storageDescriptor builds a STORAGE_DEVICE_DESCRIPTOR with the vendor,
// product, revision and serial strings after the fixed fields.
func storageDescriptor(vendor, product, revision, serial string) []byte {
	d := make([]byte, storageDescriptorFixed)
	put := func(field int, s string) {
		if s == "" {
			return
		}
		binary.LittleEndian.PutUint32(d[field:], uint32(len(d)))
		d = append(append(d, s...), 0)
	}
	put(storageVendorIDOffset, vendor)
	put(storageProductIDOffset, product)
	put(20, revision)
	put(24, serial)
	binary.LittleEndian.PutUint32(d[4:], uint32(len(d)))
	return d
}

func TestStorageModelReadsVendorAndProductOnly(t *testing.T) {
	for _, tc := range []struct {
		name, vendor, product, want string
	}{
		{"nvme placeholder vendor", "NVMe", "WD PC SDDPNQD-512G-1006 ", "WD PC SDDPNQD-512G-1006"},
		{"serial-shaped token", "NVMe", "WD PC SN740 SDDPNQD-512G-1006 ", ""},
		{"ata placeholder vendor", "ATA     ", "Samsung SSD 870 EVO 1TB", "Samsung SSD 870 EVO 1TB"},
		{"distinct vendor", "Kingston", "DataTraveler 3.0", "Kingston DataTraveler 3.0"},
		{"product repeats vendor", "SAMSUNG", "SAMSUNG MZVL2512HCJQ", "SAMSUNG MZVL2512HCJQ"},
		{"no strings", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := storageDescriptor(tc.vendor, tc.product, "FW1.0", "SERIAL0042")
			got := StorageModel(d)
			if got != tc.want || strings.Contains(got, "SERIAL") || strings.Contains(got, "FW1.0") {
				t.Fatalf("StorageModel = %q, want %q", got, tc.want)
			}
		})
	}
	bad := storageDescriptor("Vendor", "Product", "", "")
	binary.LittleEndian.PutUint32(bad[storageProductIDOffset:], 4000) // outside the descriptor
	if got := StorageModel(bad); got != "Vendor" {
		t.Fatalf("out-of-range offset = %q", got)
	}
	if got := StorageModel(make([]byte, 10)); got != "" {
		t.Fatalf("short descriptor = %q", got)
	}
}

func TestBatteryDeviceNameDecodesUTF16(t *testing.T) {
	encode := func(s string) []byte {
		var b []byte
		for _, u := range utf16.Encode([]rune(s)) {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
		return b
	}
	if got := BatteryDeviceName(append(encode(" 5B10W51867 "), 0, 0, 'x', 0)); got != "5B10W51867" {
		t.Fatalf("name = %q", got)
	}
	if got := BatteryDeviceName(nil); got != "" {
		t.Fatalf("empty name = %q", got)
	}
}

func TestCPUInfoModel(t *testing.T) {
	info := "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) Ultra 7 155H\nprocessor\t: 1\nmodel name\t: other\n"
	if got := CPUInfoModel(strings.NewReader(info)); got != "Intel Core Ultra 7 155H" {
		t.Fatalf("model = %q", got)
	}
	if got := CPUInfoModel(strings.NewReader("processor\t: 0\nBogoMIPS\t: 48.00\n")); got != "" {
		t.Fatalf("arm cpuinfo = %q", got)
	}
}

func TestInventoryFromHardwareDropsInvalidComponents(t *testing.T) {
	profile := &contracts.HardwareProfileV1{Manufacturer: "lenovo", Model: "thinkpad t14 gen 5", ManufactureYear: 2024, HardwareClass: "laptop"}
	components := []contracts.ComponentV2{
		{ID: "cpu-0", Type: "cpu", Model: "Intel Core Ultra 5 125U"},
		{ID: "cpu-0", Type: "cpu", Model: "duplicate"},
		{ID: "bad id", Type: "gpu", Model: "spaces in id"},
		{ID: "memory-0", Type: "", Model: "no type"},
		{ID: "memory-1", Type: "memory", Model: "16 GB DDR5-5600 SODIMM"},
	}
	for i := 0; i < 80; i++ {
		components = append(components, contracts.ComponentV2{ID: fmt.Sprintf("network-%d", i), Type: "network", Model: "nic"})
	}
	inv := InventoryFromHardware(profile, components)
	if inv == nil || inv.Validate() != nil {
		t.Fatalf("inventory = %+v", inv)
	}
	if inv.Manufacturer != "lenovo" || inv.HardwareClass != "laptop" || len(inv.Components) != 64 {
		t.Fatalf("inventory = %+v (%d components)", inv, len(inv.Components))
	}
	if inv.Components[0].Model != "Intel Core Ultra 5 125U" || inv.Components[1].ID != "memory-1" {
		t.Fatalf("first components = %+v", inv.Components[:2])
	}
	// A profile that does not validate is left out; the components stay.
	bad := InventoryFromHardware(&contracts.HardwareProfileV1{Manufacturer: "Not Lowercase", Model: "x"}, components[:1])
	if bad == nil || bad.Manufacturer != "" || len(bad.Components) != 1 {
		t.Fatalf("invalid profile inventory = %+v", bad)
	}
	if InventoryFromHardware(nil, nil) != nil {
		t.Fatal("empty inventory was not nil")
	}
}

func TestInventoryReaderReportsEachReadOnce(t *testing.T) {
	now := time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC)
	var reads atomic.Int32
	reader := &InventoryReader{
		Read: func(context.Context) (*contracts.InventoryV2, error) {
			n := reads.Add(1)
			return &contracts.InventoryV2{Components: []contracts.ComponentV2{{ID: "cpu-0", Type: "cpu", Model: fmt.Sprintf("read %d", n)}}}, nil
		},
		Interval: time.Hour,
		Now:      func() time.Time { return now },
	}
	first, fresh, err := reader.Current(context.Background())
	if err != nil || !fresh || first.Components[0].Model != "read 1" {
		t.Fatalf("first = %+v fresh=%v err=%v", first, fresh, err)
	}
	again, fresh, err := reader.Current(context.Background())
	if err != nil || fresh || again != first || reads.Load() != 1 {
		t.Fatalf("cached = %+v fresh=%v err=%v reads=%d", again, fresh, err, reads.Load())
	}
	now = now.Add(time.Hour)
	next, fresh, err := reader.Current(context.Background())
	if err != nil || !fresh || next.Components[0].Model != "read 2" {
		t.Fatalf("after interval = %+v fresh=%v err=%v", next, fresh, err)
	}

	failing := &InventoryReader{Read: func(context.Context) (*contracts.InventoryV2, error) { return nil, errors.New("smbios") }}
	if got, fresh, err := failing.Current(context.Background()); got != nil || fresh || err == nil {
		t.Fatalf("failed read = %+v fresh=%v err=%v", got, fresh, err)
	}
	invalid := &InventoryReader{Read: func(context.Context) (*contracts.InventoryV2, error) {
		return &contracts.InventoryV2{}, nil // nil components do not validate
	}}
	if got, fresh, err := invalid.Current(context.Background()); got != nil || fresh || err == nil {
		t.Fatalf("invalid read = %+v fresh=%v err=%v", got, fresh, err)
	}
	if got, fresh, err := (*InventoryReader)(nil).Current(context.Background()); got != nil || fresh || err != nil {
		t.Fatal("nil reader returned data")
	}
}

func TestEndpointTelemetryV2AttachesInventory(t *testing.T) {
	sample := SensorSample{CollectedAt: time.Now(), Sources: []SourceResult{{Source: SensorCPU,
		Readings: []SensorReading{{Metric: MetricCPUUtilization, Unit: UnitPercent, Value: f64(12)}}}}}
	inv := &contracts.InventoryV2{Manufacturer: "hp", Model: "victus 15-fb0xxx", HardwareClass: "laptop",
		Components: []contracts.ComponentV2{{ID: "cpu-0", Type: "cpu", Model: "AMD Ryzen 5 7535HS"}}}
	payload, err := EndpointTelemetryV2(sample, "device-1", nil, nil, inv)
	if err != nil {
		t.Fatal(err)
	}
	if payload.Inventory.Manufacturer != "hp" || len(payload.Inventory.Components) != 1 {
		t.Fatalf("inventory = %+v", payload.Inventory)
	}
	payload.Inventory.Components[0].Model = "changed"
	if inv.Components[0].Model != "AMD Ryzen 5 7535HS" {
		t.Fatal("payload shares the reader's component list")
	}
	// An inventory that does not validate is left out, not the sample.
	bad := &contracts.InventoryV2{Manufacturer: "Upper Case", Components: []contracts.ComponentV2{}}
	payload, err = EndpointTelemetryV2(sample, "device-1", nil, nil, bad)
	if err != nil || payload.Inventory.Manufacturer != "" || payload.Inventory.Components == nil {
		t.Fatalf("invalid inventory: payload=%+v err=%v", payload.Inventory, err)
	}
}
