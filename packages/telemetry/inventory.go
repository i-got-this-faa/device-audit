package telemetry

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// Hardware inventory (telemetry v2 inventory). The machine maker, model,
// build year and class come from the same SMBIOS profile enrollment reports.
// Components carry a source-local ID and a free-form model; manufacturer and
// manufacture_year stay omitted on components. Serial numbers, UUIDs, asset
// tags, SKUs, part numbers, firmware revisions and device instance paths are
// never read.

// Component types and ID prefixes. A disk-N or battery-N component uses the
// same N as the condition.v1 storage or battery entry for that device.
const (
	ComponentCPU     = "cpu"
	ComponentMemory  = "memory"
	ComponentGPU     = "gpu"
	ComponentNetwork = "network"
	ComponentStorage = "storage"
	ComponentBattery = "battery"

	// InventoryInterval is the shortest gap between two inventory reads.
	// Installed hardware changes rarely; a sampling loop sends a newly read
	// inventory once instead of repeating it in every sample.
	InventoryInterval = time.Hour

	maxComponentModelRunes = 128
	maxInventoryComponents = 64
	maxCPUInfoLines        = 4096
)

// InventoryFromHardware assembles an inventory from the hardware profile and
// the components the platform read. Each component is checked on its own
// against the contract and dropped when invalid; a repeated ID keeps its first
// component; the list stops at 64. Profile fields that do not validate are
// left out. It returns nil when neither a profile field nor a component is
// left.
func InventoryFromHardware(profile *contracts.HardwareProfileV1, components []contracts.ComponentV2) *contracts.InventoryV2 {
	inv := contracts.InventoryV2{Components: []contracts.ComponentV2{}}
	seen := map[string]bool{}
	for _, c := range components {
		if len(inv.Components) == maxInventoryComponents {
			break
		}
		if seen[c.ID] || (contracts.InventoryV2{Components: []contracts.ComponentV2{c}}).Validate() != nil {
			continue
		}
		seen[c.ID] = true
		inv.Components = append(inv.Components, c)
	}
	if profile != nil {
		withProfile := inv
		withProfile.Manufacturer, withProfile.Model = profile.Manufacturer, profile.Model
		withProfile.ManufactureYear, withProfile.HardwareClass = profile.ManufactureYear, profile.HardwareClass
		if withProfile.Validate() == nil {
			inv = withProfile
		}
	}
	if len(inv.Components) == 0 && inv.Manufacturer == "" && inv.Model == "" && inv.ManufactureYear == 0 && inv.HardwareClass == "" {
		return nil
	}
	return &inv
}

// ComponentModel tidies a firmware or driver string for a component model:
// control characters and invalid UTF-8 become spaces, runs of spaces
// collapse, the ends are trimmed and the result is cut to 128 runes.
// Placeholder strings such as "To Be Filled By O.E.M." become "".
func ComponentModel(raw string) string {
	raw = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(raw, " "))
	model := strings.Join(strings.Fields(raw), " ")
	if cleanLabel(model) == "" {
		return ""
	}
	if utf8.RuneCountInString(model) > maxComponentModelRunes {
		model = strings.TrimSpace(string([]rune(model)[:maxComponentModelRunes]))
	}
	return model
}

// CPUModel tidies a processor name: it drops the (R), (TM) and (tm) marks,
// in any letter case, before ComponentModel.
func CPUModel(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); {
		if mark := trademarkAt(raw[i:]); mark > 0 {
			i += mark
			continue
		}
		b.WriteByte(raw[i])
		i++
	}
	return ComponentModel(b.String())
}

func trademarkAt(s string) int {
	for _, mark := range []string{"(r)", "(tm)"} {
		if len(s) >= len(mark) && strings.EqualFold(s[:len(mark)], mark) {
			return len(mark)
		}
	}
	return 0
}

// SMBIOSProcessor is one populated SMBIOS type 4 socket. Only the processor
// version string is kept; the serial number, asset tag and part number
// strings are never read.
type SMBIOSProcessor struct {
	Version string
}

// SMBIOSMemoryDevice is one populated SMBIOS type 17 device. A zero field is
// unknown. The serial number, asset tag, part number and manufacturer strings
// are never read.
type SMBIOSMemoryDevice struct {
	SizeKB     uint64
	FormFactor byte
	MemoryType byte
	// SpeedMTs is the configured speed when the firmware reports one, else
	// the maximum rated speed, in MT/s.
	SpeedMTs uint32
}

// SMBIOSComponents holds every populated processor and memory device of a
// table, in table order.
type SMBIOSComponents struct {
	Processors []SMBIOSProcessor
	Memory     []SMBIOSMemoryDevice
}

// SMBIOS type 4 and type 17 field offsets from the start of the structure.
const (
	smbiosProcessorVersion  = 0x10
	smbiosProcessorStatus   = 0x18
	smbiosSocketPopulated   = 0x40
	smbiosMemorySize        = 0x0C
	smbiosMemoryFormFactor  = 0x0E
	smbiosMemoryType        = 0x12
	smbiosMemorySpeed       = 0x15
	smbiosMemoryExtSize     = 0x1C
	smbiosMemoryConfSpeed   = 0x20
	smbiosMemoryExtSpeed    = 0x54
	smbiosMemoryExtConfSpd  = 0x58
	smbiosMemorySizeUnknown = 0xFFFF
	smbiosMemorySizeExt     = 0x7FFF
	smbiosMemorySizeKB      = 0x8000
	smbiosSpeedExt          = 0xFFFF
)

// ParseSMBIOSComponents reads every type 4 (processor) and type 17 (memory
// device) structure. A processor needs the Status byte with the socket
// populated bit; a memory device needs a Size word other than 0 (no device
// installed). Every field is read only when the structure is long enough to
// hold it; a shorter structure leaves that field unknown.
func ParseSMBIOSComponents(table []byte) (SMBIOSComponents, error) {
	var out SMBIOSComponents
	err := walkSMBIOS(table, func(s smbiosStructure) {
		switch s.kind {
		case 4:
			if status, ok := smbiosByte(s.formatted, smbiosProcessorStatus); ok && status&smbiosSocketPopulated != 0 {
				out.Processors = append(out.Processors, SMBIOSProcessor{Version: s.text(smbiosProcessorVersion)})
			}
		case 17:
			if d, ok := parseMemoryDevice(s.formatted); ok {
				out.Memory = append(out.Memory, d)
			}
		}
	})
	return out, err
}

func parseMemoryDevice(f []byte) (SMBIOSMemoryDevice, bool) {
	size, ok := smbiosWord(f, smbiosMemorySize)
	if !ok || size == 0 {
		return SMBIOSMemoryDevice{}, false
	}
	var d SMBIOSMemoryDevice
	switch {
	case size == smbiosMemorySizeUnknown:
	case size == smbiosMemorySizeExt:
		if ext, ok := smbiosDword(f, smbiosMemoryExtSize); ok {
			d.SizeKB = uint64(ext&0x7FFFFFFF) * 1024
		}
	case size&smbiosMemorySizeKB != 0:
		d.SizeKB = uint64(size &^ smbiosMemorySizeKB)
	default:
		d.SizeKB = uint64(size) * 1024
	}
	d.FormFactor, _ = smbiosByte(f, smbiosMemoryFormFactor)
	d.MemoryType, _ = smbiosByte(f, smbiosMemoryType)
	d.SpeedMTs = smbiosSpeed(f, smbiosMemoryConfSpeed, smbiosMemoryExtConfSpd)
	if d.SpeedMTs == 0 {
		d.SpeedMTs = smbiosSpeed(f, smbiosMemorySpeed, smbiosMemoryExtSpeed)
	}
	return d, true
}

// smbiosSpeed reads a speed word; 0xFFFF defers to the extended dword.
func smbiosSpeed(f []byte, word, ext int) uint32 {
	v, ok := smbiosWord(f, word)
	if !ok {
		return 0
	}
	if v == smbiosSpeedExt {
		e, ok := smbiosDword(f, ext)
		if !ok {
			return 0
		}
		return e & 0x7FFFFFFF
	}
	return uint32(v)
}

func smbiosByte(f []byte, at int) (byte, bool) {
	if at+1 > len(f) {
		return 0, false
	}
	return f[at], true
}

func smbiosWord(f []byte, at int) (uint16, bool) {
	if at+2 > len(f) {
		return 0, false
	}
	return binary.LittleEndian.Uint16(f[at:]), true
}

func smbiosDword(f []byte, at int) (uint32, bool) {
	if at+4 > len(f) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(f[at:]), true
}

// MemoryModel describes a memory device such as "16 GB DDR5-5600 SODIMM".
// Unknown parts are left out.
func MemoryModel(d SMBIOSMemoryDevice) string {
	var parts []string
	switch kb := d.SizeKB; {
	case kb == 0:
	case kb%(1<<20) == 0:
		parts = append(parts, fmt.Sprintf("%d GB", kb>>20))
	case kb%(1<<10) == 0:
		parts = append(parts, fmt.Sprintf("%d MB", kb>>10))
	default:
		parts = append(parts, fmt.Sprintf("%d KB", kb))
	}
	kind := map[byte]string{0x18: "DDR3", 0x1A: "DDR4", 0x1D: "LPDDR3", 0x1E: "LPDDR4", 0x22: "DDR5", 0x23: "LPDDR5"}[d.MemoryType]
	switch {
	case kind != "" && d.SpeedMTs > 0:
		parts = append(parts, fmt.Sprintf("%s-%d", kind, d.SpeedMTs))
	case kind != "":
		parts = append(parts, kind)
	case d.SpeedMTs > 0:
		parts = append(parts, fmt.Sprintf("%d MT/s", d.SpeedMTs))
	}
	if form := map[byte]string{0x09: "DIMM", 0x0D: "SODIMM", 0x0B: "on-board"}[d.FormFactor]; form != "" {
		parts = append(parts, form)
	}
	return strings.Join(parts, " ")
}

// ComponentsFromSMBIOS returns cpu-N for each populated processor socket and
// memory-N for each populated memory device, numbered in table order.
func ComponentsFromSMBIOS(parts SMBIOSComponents) []contracts.ComponentV2 {
	out := make([]contracts.ComponentV2, 0, len(parts.Processors)+len(parts.Memory))
	for i, p := range parts.Processors {
		out = append(out, contracts.ComponentV2{ID: fmt.Sprintf("cpu-%d", i), Type: ComponentCPU, Model: CPUModel(p.Version)})
	}
	for i, d := range parts.Memory {
		out = append(out, contracts.ComponentV2{ID: fmt.Sprintf("memory-%d", i), Type: ComponentMemory, Model: MemoryModel(d)})
	}
	return out
}

// PnPDevice is one present device of a setup class: its device description
// and the name of the bus enumerator that found it.
type PnPDevice struct {
	Description string
	Enumerator  string
}

// PnPComponents keeps physical devices, those whose enumerator is one of
// enumerators (compared without letter case), with a non-empty description.
// IDs are prefix-N in enumeration order of the kept devices.
func PnPComponents(devices []PnPDevice, kind, prefix string, enumerators ...string) []contracts.ComponentV2 {
	var out []contracts.ComponentV2
	for _, d := range devices {
		physical := false
		for _, e := range enumerators {
			physical = physical || strings.EqualFold(strings.TrimSpace(d.Enumerator), e)
		}
		model := ComponentModel(d.Description)
		if !physical || model == "" {
			continue
		}
		out = append(out, contracts.ComponentV2{ID: fmt.Sprintf("%s-%d", prefix, len(out)), Type: kind, Model: model})
	}
	return out
}

// STORAGE_DEVICE_DESCRIPTOR string offsets. The ProductRevisionOffset (20)
// and SerialNumberOffset (24) strings are never read. Strings start at or
// after RawDeviceProperties (36), past the fixed fields.
const (
	storageVendorIDOffset  = 12
	storageProductIDOffset = 16
	storageDescriptorFixed = 36
	maxStorageIDBytes      = 256
)

// StorageModel joins the vendor and product ID strings of a
// STORAGE_DEVICE_DESCRIPTOR. Each is a NUL-terminated ASCII string at the
// offset its field names, inside the descriptor; offset 0 means absent. The
// vendor is left out when it is a bus placeholder ("ATA", "NVMe") or the
// product already starts with it.
func StorageModel(descriptor []byte) string {
	limit := len(descriptor)
	if limit < storageDescriptorBusTypeOffset+4 {
		return ""
	}
	if size := int(binary.LittleEndian.Uint32(descriptor[4:])); size >= storageDescriptorBusTypeOffset+4 && size < limit {
		limit = size
	}
	text := func(field int) string {
		at := int(binary.LittleEndian.Uint32(descriptor[field:]))
		if at < storageDescriptorFixed || at >= limit {
			return ""
		}
		var b strings.Builder
		for i := at; i < limit && i < at+maxStorageIDBytes && descriptor[i] != 0; i++ {
			c := descriptor[i]
			if c < 0x20 || c > 0x7e {
				c = ' '
			}
			b.WriteByte(c)
		}
		return strings.Join(strings.Fields(b.String()), " ")
	}
	vendor, product := text(storageVendorIDOffset), text(storageProductIDOffset)
	if strings.EqualFold(vendor, "ATA") || strings.EqualFold(vendor, "NVMe") ||
		(vendor != "" && len(product) >= len(vendor) && strings.EqualFold(product[:len(vendor)], vendor)) {
		vendor = ""
	}
	return ComponentModel(strings.TrimSpace(vendor + " " + product))
}

// BatteryDeviceName decodes the BatteryDeviceName answer of
// IOCTL_BATTERY_QUERY_INFORMATION: a little-endian UTF-16 string, ended by a
// NUL or the buffer. It returns "" for an empty or placeholder name.
func BatteryDeviceName(b []byte) string {
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u := binary.LittleEndian.Uint16(b[i:])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	name, _ := DecodeUTF16(units)
	return ComponentModel(name)
}

// CPUInfoModel returns the first "model name" value of /proc/cpuinfo, tidied
// as a processor name, or "" when there is none (as on most ARM kernels).
func CPUInfoModel(r io.Reader) string {
	scanner := bufio.NewScanner(r)
	for lines := 0; lines < maxCPUInfoLines && scanner.Scan(); lines++ {
		key, value, ok := strings.Cut(scanner.Text(), ":")
		if ok && strings.TrimSpace(key) == "model name" {
			return CPUModel(value)
		}
	}
	return ""
}

// InventoryReader reads the platform inventory under its own deadline and
// reuses it for Interval. It is safe for concurrent use. A read still blocked
// when its deadline passes is abandoned; no new read starts until it returns,
// and its late result is published then.
type InventoryReader struct {
	// Read returns nil when nothing usable was read.
	Read     func(context.Context) (*contracts.InventoryV2, error)
	Deadline time.Duration
	Interval time.Duration
	Now      func() time.Time

	cache cachedRead[contracts.InventoryV2]
}

// NewInventoryReader returns the platform reader with DefaultSensorDeadline
// and InventoryInterval.
func NewInventoryReader() *InventoryReader {
	return &InventoryReader{Read: PlatformInventory, Deadline: DefaultSensorDeadline, Interval: InventoryInterval}
}

// Current returns the cached inventory, or reads a new one when the interval
// has passed. fresh is true for the first call that returns a newly read
// inventory, so a sampling loop can send each read once. A failed, invalid or
// timed-out read returns nil and the error, and the next read waits for the
// interval. A nil reader returns nil.
func (r *InventoryReader) Current(ctx context.Context) (inventory *contracts.InventoryV2, fresh bool, err error) {
	if r == nil || r.Read == nil {
		return nil, false, nil
	}
	interval := r.Interval
	if interval <= 0 {
		interval = InventoryInterval
	}
	return r.cache.current(ctx, "inventory", r.Read, (*contracts.InventoryV2).Validate, r.Deadline, interval, r.Now)
}
