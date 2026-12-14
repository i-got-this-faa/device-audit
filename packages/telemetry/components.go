package telemetry

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	maxCollectedComponents = 64
	maxDMITableBytes       = 1 << 20
	maxSysfsValueBytes     = 256
)

var (
	// SMBIOS type 17 often reports JEDEC bank/manufacturer hex codes instead of
	// vendor names. Map the common ones and drop unknown hex codes.
	jedecMemoryMakers = map[string]string{
		"00ce": "samsung", "80ce": "samsung", "ce00": "samsung",
		"00ad": "sk hynix", "80ad": "sk hynix", "ad00": "sk hynix",
		"002c": "micron", "802c": "micron", "2c00": "micron",
		"0198": "kingston", "9801": "kingston",
		"029e": "corsair", "9e02": "corsair",
		"04cb": "adata", "cb04": "adata",
		"030b": "nanya", "0b03": "nanya",
		"0443": "ramaxel", "4304": "ramaxel",
		"059b": "crucial", "9b05": "crucial",
		"859b": "crucial",
		"06c1": "asint",
		"04cd": "g skill", "cd04": "g skill",
	}
	hexCodePattern     = regexp.MustCompile(`^(0x)?[0-9a-f]{4,8}$`)
	nvmeNamespaceBlock = regexp.MustCompile(`^(nvme[0-9]+)n[0-9]+$`)
	knownGPUVendors    = []string{"nvidia", "amd", "intel", "apple", "qualcomm", "arm", "matrox", "aspeed"}
)

// SMBIOSMemoryDevice holds catalog-only fields from one populated SMBIOS
// type 17 structure. Serial number (offset 0x18) and asset tag (offset 0x19)
// are never read.
type SMBIOSMemoryDevice struct {
	Manufacturer string
	PartNumber   string
	SizeMiB      uint64
	MemoryType   string
	SpeedMTs     uint32
}

// ParseSMBIOSMemoryDevices decodes all populated SMBIOS type 17 (Memory Device)
// entries from a raw SMBIOS structure table. Empty slots (Size == 0) are
// skipped. Serial number and asset tag offsets are never accessed.
func ParseSMBIOSMemoryDevices(table []byte) ([]SMBIOSMemoryDevice, error) {
	var out []SMBIOSMemoryDevice
	for offset := 0; offset+4 <= len(table); {
		kind, length := table[offset], int(table[offset+1])
		if length < 4 || offset+length > len(table) {
			return nil, errSMBIOSTable
		}
		formatted := table[offset : offset+length]
		var strs []string
		end := offset + length
		for {
			next := indexZero(table, end)
			if next < 0 {
				return nil, errSMBIOSTable
			}
			if next == end {
				if len(strs) == 0 && next+1 < len(table) && table[next+1] == 0 {
					end = next + 2
				} else {
					end = next + 1
				}
				break
			}
			strs = append(strs, string(table[end:next]))
			end = next + 1
		}
		text := func(at int) string {
			if at >= len(formatted) || formatted[at] == 0 || int(formatted[at]) > len(strs) {
				return ""
			}
			return strings.TrimSpace(strs[formatted[at]-1])
		}
		if kind == 17 && length >= 0x0E {
			sizeRaw := binary.LittleEndian.Uint16(formatted[0x0C:0x0E])
			if sizeRaw != 0 { // 0x0000 means no module installed in this slot.
				var dev SMBIOSMemoryDevice
				switch {
				case sizeRaw == 0xFFFF:
					// Unknown size: omit rather than invent.
				case sizeRaw == 0x7FFF:
					if length >= 0x20 {
						ext := binary.LittleEndian.Uint32(formatted[0x1C:0x20]) & 0x7FFFFFFF
						dev.SizeMiB = uint64(ext)
					}
				case sizeRaw&0x8000 != 0:
					// Bit 15 set means KiB; convert to whole MiB.
					dev.SizeMiB = uint64(sizeRaw&0x7FFF) / 1024
				default:
					dev.SizeMiB = uint64(sizeRaw)
				}
				if length > 0x12 {
					dev.MemoryType = smbiosMemoryType(formatted[0x12])
				}
				if length >= 0x17 {
					speed := binary.LittleEndian.Uint16(formatted[0x15:0x17])
					switch speed {
					case 0:
					case 0xFFFF:
						if length >= 0x58 {
							dev.SpeedMTs = binary.LittleEndian.Uint32(formatted[0x54:0x58]) & 0x7FFFFFFF
						}
					default:
						dev.SpeedMTs = uint32(speed)
					}
				}
				if dev.SpeedMTs == 0 && length >= 0x22 {
					cfgSpeed := binary.LittleEndian.Uint16(formatted[0x20:0x22])
					switch cfgSpeed {
					case 0:
					case 0xFFFF:
						if length >= 0x5C {
							dev.SpeedMTs = binary.LittleEndian.Uint32(formatted[0x58:0x5C]) & 0x7FFFFFFF
						}
					default:
						dev.SpeedMTs = uint32(cfgSpeed)
					}
				}
				// Offset 0x17 is Manufacturer; 0x18 (Serial) and 0x19 (Asset Tag)
				// are deliberately skipped; 0x1A is PartNumber.
				dev.Manufacturer = text(0x17)
				dev.PartNumber = text(0x1A)
				out = append(out, dev)
				if len(out) == maxCollectedComponents {
					break
				}
			}
		}
		if kind == 127 {
			break
		}
		offset = end
	}
	return out, nil
}

func smbiosMemoryType(code byte) string {
	switch code {
	case 0x12:
		return "ddr"
	case 0x13:
		return "ddr2"
	case 0x14:
		return "ddr2 fb-dimm"
	case 0x18:
		return "ddr3"
	case 0x1A:
		return "ddr4"
	case 0x1B:
		return "lpddr"
	case 0x1C:
		return "lpddr2"
	case 0x1D:
		return "lpddr3"
	case 0x1E:
		return "lpddr4"
	case 0x22:
		return "ddr5"
	case 0x23:
		return "lpddr5"
	default:
		return ""
	}
}

func normalizeMemoryManufacturer(raw string) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	trimmed = strings.TrimPrefix(trimmed, "0x")
	if mapped, ok := jedecMemoryMakers[trimmed]; ok {
		return mapped
	}
	if hexCodePattern.MatchString(strings.ToLower(strings.TrimSpace(raw))) {
		return ""
	}
	return catalogLabel(maker(raw))
}

// ComponentsFromSMBIOSMemory converts parsed SMBIOS type 17 records into
// validated ComponentV2 entries. part_number is populated only when the raw
// SMBIOS PartNumber passes the dedicated MPN validator.
func ComponentsFromSMBIOSMemory(devices []SMBIOSMemoryDevice) []contracts.ComponentV2 {
	var out []contracts.ComponentV2
	for i, d := range devices {
		if len(out) >= maxCollectedComponents {
			break
		}
		var desc []string
		if d.MemoryType != "" {
			desc = append(desc, d.MemoryType)
		}
		if d.SizeMiB > 0 {
			desc = append(desc, strconv.FormatUint(d.SizeMiB, 10)+" mib")
		}
		if d.SpeedMTs > 0 {
			desc = append(desc, strconv.FormatUint(uint64(d.SpeedMTs), 10)+" mts")
		}
		partNumber, _ := contracts.NormalizePartNumber(d.PartNumber)
		c := contracts.ComponentV2{
			ID:           fmt.Sprintf("memory:dimm-%d", i),
			Type:         "memory",
			Manufacturer: normalizeMemoryManufacturer(d.Manufacturer),
			Model:        catalogLabel(strings.Join(desc, " ")),
			PartNumber:   partNumber,
		}
		if c.Manufacturer == "" && c.Model == "" && c.PartNumber == "" {
			continue
		}
		out = append(out, c)
	}
	return out
}

// StorageIdentity holds catalog-only fields from STORAGE_DEVICE_DESCRIPTOR or
// Linux sysfs. SerialNumberOffset (offset 24) and firmware revision (offset 20)
// are never read.
type StorageIdentity struct {
	Vendor    string
	Product   string
	BusType   uint32
	Removable bool
}

// ParseStorageDeviceIdentity reads only RemovableMedia, VendorId, ProductId and
// BusType from a Windows STORAGE_DEVICE_DESCRIPTOR buffer. SerialNumberOffset
// and ProductRevisionOffset are never read.
func ParseStorageDeviceIdentity(b []byte) (StorageIdentity, error) {
	if len(b) < storageDescriptorBusTypeOffset+4 {
		return StorageIdentity{}, errors.New("telemetry: storage descriptor truncated")
	}
	size := binary.LittleEndian.Uint32(b[4:8])
	if size < storageDescriptorBusTypeOffset+4 {
		return StorageIdentity{}, errors.New("telemetry: storage descriptor too small")
	}
	limit := min(len(b), int(size))
	return StorageIdentity{
		Removable: b[10] != 0,
		Vendor:    cStringAt(b[:limit], binary.LittleEndian.Uint32(b[12:16])),
		Product:   cStringAt(b[:limit], binary.LittleEndian.Uint32(b[16:20])),
		BusType:   binary.LittleEndian.Uint32(b[storageDescriptorBusTypeOffset : storageDescriptorBusTypeOffset+4]),
	}, nil
}

func cStringAt(buf []byte, off uint32) string {
	if off == 0 || int(off) >= len(buf) {
		return ""
	}
	start := int(off)
	end := min(len(buf), start+128)
	for i := start; i < end; i++ {
		if buf[i] == 0 {
			end = i
			break
		}
	}
	return strings.TrimSpace(string(buf[start:end]))
}

// storagePartNumber extracts a validated MPN from a disk ProductId/model field.
// It accepts the trimmed field directly, or after stripping an exact leading
// vendor prefix when Vendor is reported separately. Multi-word or ambiguous
// strings are rejected rather than guessed.
func storagePartNumber(vendor, product string) string {
	product = strings.TrimSpace(product)
	if product == "" {
		return ""
	}
	if mpn, err := contracts.NormalizePartNumber(product); err == nil {
		return mpn
	}
	v := strings.TrimSpace(vendor)
	if v != "" && len(product) > len(v)+1 && strings.EqualFold(product[:len(v)], v) && product[len(v)] == ' ' {
		rest := strings.TrimSpace(product[len(v)+1:])
		if mpn, err := contracts.NormalizePartNumber(rest); err == nil {
			return mpn
		}
	}
	return ""
}

// ComponentFromStorage builds a validated storage ComponentV2 from catalog
// vendor and product fields. Removable and USB devices are skipped.
func ComponentFromStorage(id string, info StorageIdentity) (contracts.ComponentV2, bool) {
	if info.Removable || info.BusType == BusTypeUSB {
		return contracts.ComponentV2{}, false
	}
	mfg := catalogLabel(maker(info.Vendor))
	modelRaw := cleanLabel(info.Product)
	if mfg != "" {
		modelRaw = strings.TrimPrefix(modelRaw, mfg+" ")
	}
	c := contracts.ComponentV2{
		ID:           id,
		Type:         "storage",
		Manufacturer: mfg,
		Model:        catalogLabel(modelRaw),
		PartNumber:   storagePartNumber(info.Vendor, info.Product),
	}
	if c.Manufacturer == "" && c.Model == "" && c.PartNumber == "" {
		return contracts.ComponentV2{}, false
	}
	if (contracts.InventoryV2{Components: []contracts.ComponentV2{c}}).Validate() != nil {
		return contracts.ComponentV2{}, false
	}
	return c, true
}

// ComponentFromBattery builds a descriptive battery ComponentV2. Battery device
// names are never placed in part_number.
func ComponentFromBattery(id, manufacturer, deviceName string, manufactureYear int, now time.Time) (contracts.ComponentV2, bool) {
	mfg := catalogLabel(maker(manufacturer))
	modelRaw := cleanLabel(deviceName)
	if mfg != "" {
		modelRaw = strings.TrimPrefix(modelRaw, mfg+" ")
	}
	year := buildYear(now, manufactureYear)
	c := contracts.ComponentV2{
		ID:              id,
		Type:            "battery",
		Manufacturer:    mfg,
		Model:           catalogLabel(modelRaw),
		ManufactureYear: year,
	}
	if c.Manufacturer == "" && c.Model == "" && c.ManufactureYear == 0 {
		return contracts.ComponentV2{}, false
	}
	if (contracts.InventoryV2{Components: []contracts.ComponentV2{c}}).Validate() != nil {
		return contracts.ComponentV2{}, false
	}
	return c, true
}

// ComponentFromGPU builds a descriptive GPU ComponentV2 from an adapter name.
// Generic adapter names and PCI IDs are never placed in part_number.
func ComponentFromGPU(id, adapterName string) (contracts.ComponentV2, bool) {
	cleaned := cleanLabel(adapterName)
	if cleaned == "" || strings.HasPrefix(cleaned, "microsoft basic ") || strings.HasPrefix(cleaned, "microsoft remote ") {
		return contracts.ComponentV2{}, false
	}
	var mfg string
	modelRaw := cleaned
	for _, v := range knownGPUVendors {
		if cleaned == v {
			mfg = v
			modelRaw = ""
			break
		}
		if strings.HasPrefix(cleaned, v+" ") {
			mfg = v
			modelRaw = strings.TrimSpace(strings.TrimPrefix(cleaned, v+" "))
			break
		}
	}
	c := contracts.ComponentV2{
		ID:           id,
		Type:         "gpu",
		Manufacturer: catalogLabel(mfg),
		Model:        catalogLabel(modelRaw),
	}
	if c.Manufacturer == "" && c.Model == "" {
		return contracts.ComponentV2{}, false
	}
	if (contracts.InventoryV2{Components: []contracts.ComponentV2{c}}).Validate() != nil {
		return contracts.ComponentV2{}, false
	}
	return c, true
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	n := len(b) / 2
	u16 := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		v := binary.LittleEndian.Uint16(b[2*i : 2*i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return strings.TrimSpace(string(utf16.Decode(u16)))
}

// CollectLinuxComponents reads unprivileged sysfs attributes under sysRoot
// (normally "/sys"): /class/nvme/*/model, /block/*/device/{vendor,model}, and
// /class/power_supply/*/{type,scope,manufacturer,model_name}. Serial numbers,
// PCI IDs and EDID are never read. RAM is left empty when DMI is root-only or
// absent.
func CollectLinuxComponents(sysRoot string) []contracts.ComponentV2 {
	var out []contracts.ComponentV2
	appendComponent := func(c contracts.ComponentV2) {
		if len(out) < maxCollectedComponents {
			out = append(out, c)
		}
	}

	// RAM: only if DMI table happens to be readable unprivileged. Standard Linux
	// kernels expose /sys/firmware/dmi/tables/DMI as 0400 root:root, so EACCES
	// or ENOENT leaves RAM empty.
	if dmi, err := readBoundedFile(filepath.Join(sysRoot, "firmware", "dmi", "tables", "DMI"), maxDMITableBytes); err == nil && len(dmi) > 0 {
		if mems, err := ParseSMBIOSMemoryDevices(dmi); err == nil {
			for _, c := range ComponentsFromSMBIOSMemory(mems) {
				appendComponent(c)
			}
		}
	}

	// NVMe controllers: /sys/class/nvme/*/model (never serial/subsysnqn/wwid).
	seenNVMe := map[string]bool{}
	for _, name := range sortedDirNames(filepath.Join(sysRoot, "class", "nvme")) {
		model := readSysfsString(filepath.Join(sysRoot, "class", "nvme", name, "model"))
		if model == "" {
			continue
		}
		id, ok := safeComponentID("storage", name)
		if !ok {
			continue
		}
		if c, ok := ComponentFromStorage(id, StorageIdentity{Product: model, BusType: BusTypeNVMe}); ok {
			seenNVMe[name] = true
			appendComponent(c)
		}
	}

	// Block devices: /sys/block/*/device/{vendor,model}.
	for _, name := range sortedDirNames(filepath.Join(sysRoot, "block")) {
		if isVirtualBlockDevice(name) {
			continue
		}
		if m := nvmeNamespaceBlock.FindStringSubmatch(name); len(m) == 2 && seenNVMe[m[1]] {
			continue
		}
		blockDir := filepath.Join(sysRoot, "block", name)
		if readSysfsString(filepath.Join(blockDir, "removable")) == "1" {
			continue
		}
		vendor := readSysfsString(filepath.Join(blockDir, "device", "vendor"))
		model := readSysfsString(filepath.Join(blockDir, "device", "model"))
		if vendor == "" && model == "" {
			continue
		}
		id, ok := safeComponentID("storage", name)
		if !ok {
			continue
		}
		if c, ok := ComponentFromStorage(id, StorageIdentity{Vendor: vendor, Product: model}); ok {
			appendComponent(c)
		}
	}

	// Power supplies: system batteries only, manufacturer + model_name (never serial_number or part_number).
	now := time.Now().UTC()
	for _, name := range sortedDirNames(filepath.Join(sysRoot, "class", "power_supply")) {
		psDir := filepath.Join(sysRoot, "class", "power_supply", name)
		if !strings.EqualFold(readSysfsString(filepath.Join(psDir, "type")), "battery") {
			continue
		}
		if scope := readSysfsString(filepath.Join(psDir, "scope")); scope != "" && !strings.EqualFold(scope, "system") {
			continue
		}
		mfg := readSysfsString(filepath.Join(psDir, "manufacturer"))
		modelName := readSysfsString(filepath.Join(psDir, "model_name"))
		id, ok := safeComponentID("battery", name)
		if !ok {
			continue
		}
		if c, ok := ComponentFromBattery(id, mfg, modelName, 0, now); ok {
			appendComponent(c)
		}
	}

	return out
}

func isVirtualBlockDevice(name string) bool {
	for _, prefix := range []string{"loop", "ram", "dm-", "zram", "md", "sr", "fd", "nbd"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func safeComponentID(prefix, name string) (string, bool) {
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteByte(':')
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	id := b.String()
	if len(id) <= len(prefix)+1 || len(id) > 128 {
		return "", false
	}
	return id, true
}

func sortedDirNames(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func readSysfsString(path string) string {
	data, err := readBoundedFile(path, maxSysfsValueBytes)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("file unreadable or too large")
	}
	return data, nil
}

// ComponentReader caches the platform hardware component inventory across
// samples so sampling loops do not re-enumerate firmware tables and IOCTLs on
// every tick.
type ComponentReader struct {
	Read     func(context.Context) ([]contracts.ComponentV2, error)
	Interval time.Duration
	Deadline time.Duration
	Now      func() time.Time

	mu       sync.Mutex
	read     bool
	inFlight bool
	readAt   time.Time
	last     []contracts.ComponentV2
}

// NewComponentReader returns a ComponentReader wired to the platform collector.
func NewComponentReader() *ComponentReader {
	return &ComponentReader{
		Read:     PlatformComponents,
		Interval: ConditionInterval,
		Deadline: DefaultSensorDeadline,
		Now:      time.Now,
	}
}

// Current returns the cached component slice, or reads a fresh one when the
// interval has passed. A failed or timed-out read returns nil and the error;
// sampling continues without components.
func (r *ComponentReader) Current(ctx context.Context) ([]contracts.ComponentV2, error) {
	if r == nil || r.Read == nil {
		return nil, nil
	}
	now := r.Now
	if now == nil {
		now = time.Now
	}
	interval := r.Interval
	if interval <= 0 {
		interval = ConditionInterval
	}
	deadline := r.Deadline
	if deadline <= 0 || deadline > MaxSensorDeadline {
		deadline = DefaultSensorDeadline
	}
	r.mu.Lock()
	if r.inFlight || (r.read && now().Sub(r.readAt) < interval) {
		last := append([]contracts.ComponentV2(nil), r.last...)
		r.mu.Unlock()
		return last, nil
	}
	r.inFlight, r.read, r.readAt = true, true, now()
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	type outcome struct {
		comps []contracts.ComponentV2
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		out := outcome{err: errors.New("telemetry: component reader panicked")}
		defer func() {
			recover()
			r.mu.Lock()
			if out.err != nil {
				r.last = nil
			} else {
				r.last = append([]contracts.ComponentV2(nil), out.comps...)
			}
			r.inFlight = false
			r.mu.Unlock()
			done <- out
		}()
		comps, err := r.Read(ctx)
		out = outcome{comps: comps, err: err}
	}()
	var out outcome
	select {
	case out = <-done:
	case <-ctx.Done():
		out.err = ctx.Err()
	}
	if out.err != nil {
		return nil, out.err
	}
	return append([]contracts.ComponentV2(nil), out.comps...), nil
}
