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
	maxCollectedComponents     = 64
	maxDMITableBytes           = 1 << 20
	maxSysfsValueBytes         = 256
	storageDescriptorHeaderMin = 36
)

var (
	// SMBIOS type 17 often reports JEDEC bank/manufacturer hex codes instead of
	// vendor names. Map the common ones and drop unknown hex codes.
	jedecMemoryMakers = map[string]string{
		"00ce": "samsung", "80ce": "samsung", "ce00": "samsung",
		"00ad": "sk hynix", "80ad": "sk hynix", "ad00": "sk hynix",
		"002c": "micron", "802c": "micron", "2c00": "micron",
		"0198": "kingston", "8198": "kingston", "9801": "kingston",
		"029e": "corsair", "829e": "corsair", "9e02": "corsair",
		"04cb": "adata", "84cb": "adata", "cb04": "adata",
		"030b": "nanya", "830b": "nanya", "0b03": "nanya",
		"0443": "ramaxel", "8443": "ramaxel", "4304": "ramaxel",
		"059b": "crucial", "859b": "crucial", "9b05": "crucial",
		"06c1": "asint",
		"04cd": "g skill", "84cd": "g skill", "cd04": "g skill",
		"014f": "transcend", "4f01": "transcend",
		"02fe": "elpida", "fe02": "elpida",
		"03da": "apacer", "da03": "apacer",
		"04ef": "team group", "ef04": "team group",
		"0707": "patriot",
	}
	// PCI-SIG 16-bit vendor IDs for NVMe/storage controllers (lowercase 4-hex
	// without 0x prefix). Raw PCI IDs are never emitted on the wire; unknown
	// vendor IDs map to "".
	pciStorageMakers = map[string]string{
		"144d": "samsung",
		"15b7": "sandisk",
		"1b96": "western digital",
		"1344": "micron",
		"c0a9": "crucial",
		"1c5c": "sk hynix",
		"2646": "kingston",
		"1e0f": "kioxia",
		"1179": "toshiba",
		"8086": "intel",
		"025e": "solidigm",
		"1bb1": "seagate",
		"1cc1": "adata",
		"1d97": "lexar",
		"1987": "phison",
		"126f": "silicon motion",
		"1b4b": "marvell",
		"10ec": "realtek",
		"1e49": "ymtc",
		"1c5f": "memblaze",
		"106b": "apple",
		"1028": "dell",
		"103c": "hp",
		"17aa": "lenovo",
	}
	// Linux libata and Windows drivers sometimes report a bus/protocol token
	// (such as "ATA     " or "NVMe") in the SCSI Vendor field instead of the
	// hardware manufacturer.
	storageBusPlaceholders = map[string]bool{
		"ata": true, "sata": true, "scsi": true, "nvme": true, "sas": true,
	}
	// Curated leading vendor words used when a disk's ProductId carries an
	// explicit vendor prefix and VendorId is absent or a bus placeholder.
	// Ordered longest-first so multi-word names match before single words.
	knownStorageVendorPrefixes = []struct {
		prefix string
		maker  string
	}{
		{"western digital", "western digital"},
		{"silicon motion", "silicon motion"},
		{"sk hynix", "sk hynix"},
		{"samsung", "samsung"},
		{"kingston", "kingston"},
		{"micron", "micron"},
		{"crucial", "crucial"},
		{"kioxia", "kioxia"},
		{"toshiba", "toshiba"},
		{"solidigm", "solidigm"},
		{"seagate", "seagate"},
		{"sandisk", "sandisk"},
		{"corsair", "corsair"},
		{"sabrent", "sabrent"},
		{"transcend", "transcend"},
		{"hitachi", "hitachi"},
		{"fujitsu", "fujitsu"},
		{"phison", "phison"},
		{"lenovo", "lenovo"},
		{"intel", "intel"},
		{"adata", "adata"},
		{"lexar", "lexar"},
		{"hgst", "hgst"},
		{"dell", "dell"},
		{"wd", "western digital"},
		{"hp", "hp"},
	}
	crucialMPNPrefix   = regexp.MustCompile(`^CT[0-9]+(G|P|MX|BX|T)`)
	seagateMPNPrefix   = regexp.MustCompile(`^ST[0-9]{3}`)
	wdMPNPrefix        = regexp.MustCompile(`^WD[SB][0-9]`)
	hexCodePattern     = regexp.MustCompile(`^(0x)?[0-9a-f]{4,8}$`)
	nvmeNamespaceBlock = regexp.MustCompile(`^(nvme[0-9]+)n[0-9]+$`)
	knownGPUVendors    = []string{"nvidia", "amd", "intel", "apple", "qualcomm", "arm", "matrox", "aspeed"}
)

// SMBIOSMemoryModule holds catalog-only fields from one populated SMBIOS
// type 17 structure. Serial number (offset 0x18) and asset tag (offset 0x19)
// are never read.
type SMBIOSMemoryModule struct {
	Manufacturer string
	PartNumber   string
	SizeMiB      uint64
	MemoryType   string
	SpeedMTs     uint32
}

// ParseSMBIOSMemoryModules decodes all populated SMBIOS type 17 (Memory Device)
// entries from a raw SMBIOS structure table. Empty slots (Size == 0) are
// skipped. Serial number and asset tag offsets are never accessed.
func ParseSMBIOSMemoryModules(table []byte) ([]SMBIOSMemoryModule, error) {
	var out []SMBIOSMemoryModule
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
				if len(strs) == 0 {
					if next+1 >= len(table) || table[next+1] != 0 {
						return nil, errSMBIOSTable
					}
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
				var dev SMBIOSMemoryModule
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
					dev.MemoryType = moduleMemoryType(formatted[0x12])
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
				// are never read as strings, but their index bytes are checked so
				// malformed firmware that aliases Manufacturer or PartNumber to
				// SerialNumber or AssetTag cannot leak sensitive strings.
				var serialIdx, assetIdx byte
				if length > 0x18 {
					serialIdx = formatted[0x18]
				}
				if length > 0x19 {
					assetIdx = formatted[0x19]
				}
				safeType17 := func(at int) string {
					if at >= len(formatted) || formatted[at] == 0 {
						return ""
					}
					idx := formatted[at]
					if (serialIdx != 0 && idx == serialIdx) || (assetIdx != 0 && idx == assetIdx) {
						return ""
					}
					return text(at)
				}
				dev.Manufacturer = safeType17(0x17)
				dev.PartNumber = safeType17(0x1A)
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

func moduleMemoryType(code byte) string {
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
	hexKey := strings.TrimPrefix(trimmed, "0x")
	if mapped, ok := jedecMemoryMakers[hexKey]; ok {
		return mapped
	}
	if hexCodePattern.MatchString(trimmed) {
		return ""
	}
	return catalogLabel(maker(raw))
}

func resolvePCIVendorMaker(raw string) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	trimmed = strings.TrimPrefix(trimmed, "0x")
	if mapped, ok := pciStorageMakers[trimmed]; ok {
		return mapped
	}
	return ""
}

// resolveCatalogMakerFromPartNumber resolves a canonical manufacturer ONLY from
// unambiguous, vendor-exclusive catalog MPN prefixes (never guessing shared or
// short codes). Returns "" when no trusted prefix matches.
func resolveCatalogMakerFromPartNumber(mpn string) string {
	switch {
	case strings.HasPrefix(mpn, "MZVL"), strings.HasPrefix(mpn, "MZ7L"), strings.HasPrefix(mpn, "MZ7T"),
		strings.HasPrefix(mpn, "MZQL"), strings.HasPrefix(mpn, "MZ-V"), strings.HasPrefix(mpn, "MZ-7"),
		strings.HasPrefix(mpn, "M471A"), strings.HasPrefix(mpn, "M378A"), strings.HasPrefix(mpn, "M425R"),
		strings.HasPrefix(mpn, "M393A"):
		return "samsung"
	case strings.HasPrefix(mpn, "MTFD"), strings.HasPrefix(mpn, "MTC"), strings.HasPrefix(mpn, "MTA"),
		strings.HasPrefix(mpn, "MT40A"):
		return "micron"
	case crucialMPNPrefix.MatchString(mpn):
		return "crucial"
	case strings.HasPrefix(mpn, "HFS"), strings.HasPrefix(mpn, "HFM"), strings.HasPrefix(mpn, "HMA"),
		strings.HasPrefix(mpn, "HMCG"):
		return "sk hynix"
	case strings.HasPrefix(mpn, "KVR"), strings.HasPrefix(mpn, "KF4"), strings.HasPrefix(mpn, "KF5"),
		strings.HasPrefix(mpn, "KSM"):
		return "kingston"
	case wdMPNPrefix.MatchString(mpn):
		return "western digital"
	case seagateMPNPrefix.MatchString(mpn):
		return "seagate"
	case strings.HasPrefix(mpn, "KXG"), strings.HasPrefix(mpn, "KBG"):
		return "kioxia"
	default:
		return ""
	}
}

// ComponentsFromSMBIOSMemory converts parsed SMBIOS type 17 records into
// validated ComponentV2 entries. part_number is populated only when the raw
// SMBIOS PartNumber passes the dedicated MPN validator.
func ComponentsFromSMBIOSMemory(devices []SMBIOSMemoryModule) []contracts.ComponentV2 {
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
		var partNumber string
		if cleanLabel(d.PartNumber) != "" {
			partNumber, _ = contracts.NormalizePartNumber(d.PartNumber)
		}
		mfg := normalizeMemoryManufacturer(d.Manufacturer)
		if mfg == "" && partNumber != "" {
			mfg = resolveCatalogMakerFromPartNumber(partNumber)
		}
		c := contracts.ComponentV2{
			ID:           fmt.Sprintf("memory:dimm-%d", i),
			Type:         "memory",
			Manufacturer: mfg,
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
// are never read as strings. PCIVendorID (when supplied from Linux NVMe sysfs)
// is only used for curated vendor lookup and is never emitted on the wire.
type StorageIdentity struct {
	Vendor      string
	Product     string
	PCIVendorID string
	BusType     uint32
	Removable   bool
}

// ParseStorageDeviceIdentity reads only RemovableMedia, VendorId, ProductId and
// BusType from a Windows STORAGE_DEVICE_DESCRIPTOR buffer. SerialNumberOffset
// and ProductRevisionOffset strings are never read; their byte ranges are
// checked only to reject malformed descriptors whose catalog offsets overlap
// sensitive fields or lack NUL termination.
func ParseStorageDeviceIdentity(b []byte) (StorageIdentity, error) {
	if len(b) < storageDescriptorHeaderMin {
		return StorageIdentity{}, errors.New("telemetry: storage descriptor truncated")
	}
	size := binary.LittleEndian.Uint32(b[4:8])
	if size < storageDescriptorHeaderMin {
		return StorageIdentity{}, errors.New("telemetry: storage descriptor too small")
	}
	limit := len(b)
	if uint64(size) < uint64(limit) {
		limit = int(size)
	}
	buf := b[:limit]

	vendorOff := binary.LittleEndian.Uint32(buf[12:16])
	productOff := binary.LittleEndian.Uint32(buf[16:20])
	revOff := binary.LittleEndian.Uint32(buf[20:24])
	serialOff := binary.LittleEndian.Uint32(buf[24:28])

	revStart, revEnd, hasRev := descriptorSensitiveSpan(buf, revOff)
	serialStart, serialEnd, hasSerial := descriptorSensitiveSpan(buf, serialOff)
	overlapsSensitive := func(start, end int) bool {
		if hasSerial && start <= serialEnd && serialStart <= end {
			return true
		}
		if hasRev && start <= revEnd && revStart <= end {
			return true
		}
		return false
	}

	readField := func(off uint32) (string, error) {
		if off == 0 {
			return "", nil
		}
		start, end, text, ok := descriptorCStringSpan(buf, off)
		if !ok {
			return "", errors.New("telemetry: storage descriptor string malformed or unterminated")
		}
		if overlapsSensitive(start, end) {
			return "", errors.New("telemetry: storage descriptor catalog field overlaps sensitive data")
		}
		return text, nil
	}

	vendor, err := readField(vendorOff)
	if err != nil {
		return StorageIdentity{}, err
	}
	product, err := readField(productOff)
	if err != nil {
		return StorageIdentity{}, err
	}
	return StorageIdentity{
		Removable: buf[10] != 0,
		Vendor:    vendor,
		Product:   product,
		BusType:   binary.LittleEndian.Uint32(buf[storageDescriptorBusTypeOffset : storageDescriptorBusTypeOffset+4]),
	}, nil
}

// descriptorCStringSpan reads a NUL-terminated string starting at off within
// buf, returning its inclusive byte range [start, nulIndex] and trimmed text.
// Out-of-bounds, header-pointing, or unterminated strings are rejected.
func descriptorCStringSpan(buf []byte, off uint32) (int, int, string, bool) {
	if off < storageDescriptorHeaderMin || uint64(off) >= uint64(len(buf)) {
		return 0, 0, "", false
	}
	start := int(off)
	maxEnd := min(len(buf), start+128)
	for i := start; i < maxEnd; i++ {
		if buf[i] == 0 {
			return start, i, strings.TrimSpace(string(buf[start:i])), true
		}
	}
	return 0, 0, "", false
}

// descriptorSensitiveSpan computes the inclusive byte span of a sensitive
// descriptor field (serial or revision) without decoding or returning its text.
func descriptorSensitiveSpan(buf []byte, off uint32) (int, int, bool) {
	if off == 0 || uint64(off) >= uint64(len(buf)) {
		return 0, 0, false
	}
	start := int(off)
	for i := start; i < len(buf); i++ {
		if buf[i] == 0 {
			return start, i, true
		}
	}
	return start, len(buf) - 1, true
}

func extractLeadingStorageVendor(product string) (makerName, rest string) {
	trimmed := strings.TrimSpace(product)
	lower := strings.ToLower(trimmed)
	for _, entry := range knownStorageVendorPrefixes {
		if len(lower) > len(entry.prefix)+1 && strings.HasPrefix(lower, entry.prefix) && trimmed[len(entry.prefix)] == ' ' {
			return entry.maker, strings.TrimSpace(trimmed[len(entry.prefix)+1:])
		}
	}
	return "", trimmed
}

// storagePartNumber extracts a validated MPN from a disk ProductId/model field.
// It accepts the trimmed field directly, or after stripping an exact leading
// vendor prefix (either the reported Vendor or a curated leading vendor name).
// Multi-word or ambiguous strings are rejected rather than guessed.
func storagePartNumber(vendor, product string) string {
	product = strings.TrimSpace(product)
	if cleanLabel(product) == "" {
		return ""
	}
	if mpn, err := contracts.NormalizePartNumber(product); err == nil {
		return mpn
	}
	v := strings.TrimSpace(vendor)
	if v != "" && len(product) > len(v)+1 && strings.EqualFold(product[:len(v)], v) && product[len(v)] == ' ' {
		rest := strings.TrimSpace(product[len(v)+1:])
		if cleanLabel(rest) != "" {
			if mpn, err := contracts.NormalizePartNumber(rest); err == nil {
				return mpn
			}
		}
	}
	if _, rest := extractLeadingStorageVendor(product); rest != product && cleanLabel(rest) != "" {
		if mpn, err := contracts.NormalizePartNumber(rest); err == nil {
			return mpn
		}
	}
	return ""
}

// ComponentFromStorage builds a validated storage ComponentV2 from catalog
// vendor and product fields. Removable and USB devices are skipped.
// Identifier-shaped source values are rejected before deriving either model or
// part_number.
func ComponentFromStorage(id string, info StorageIdentity) (contracts.ComponentV2, bool) {
	if info.Removable || info.BusType == BusTypeUSB {
		return contracts.ComponentV2{}, false
	}
	rawVendor := strings.TrimSpace(info.Vendor)
	if isIdentifierShapedSource(rawVendor) {
		rawVendor = ""
	}
	rawProduct := strings.TrimSpace(info.Product)
	if isIdentifierShapedSource(rawProduct) {
		rawProduct = ""
	}

	mfg := catalogLabel(maker(rawVendor))
	if storageBusPlaceholders[mfg] {
		mfg = ""
	}
	if mfg == "" {
		mfg = resolvePCIVendorMaker(info.PCIVendorID)
	}
	prefixMaker, strippedProduct := extractLeadingStorageVendor(rawProduct)
	if mfg == "" && prefixMaker != "" {
		mfg = catalogLabel(prefixMaker)
	}

	partNumber := storagePartNumber(rawVendor, rawProduct)
	if mfg == "" && partNumber != "" {
		mfg = resolveCatalogMakerFromPartNumber(partNumber)
	}

	modelSource := rawProduct
	if prefixMaker != "" && (mfg == "" || mfg == prefixMaker) {
		modelSource = strippedProduct
	}
	modelRaw := cleanLabel(modelSource)
	if mfg != "" {
		modelRaw = strings.TrimPrefix(modelRaw, mfg+" ")
	}
	c := contracts.ComponentV2{
		ID:           id,
		Type:         "storage",
		Manufacturer: mfg,
		Model:        catalogLabel(modelRaw),
		PartNumber:   partNumber,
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

// collectLinuxMemory reads the DMI table, which standard kernels show only to
// root. It returns an empty list when the table is unreadable or absent.
func collectLinuxMemory(sysRoot string) []contracts.ComponentV2 {
	if dmi, err := readBoundedFile(filepath.Join(sysRoot, "firmware", "dmi", "tables", "DMI"), maxDMITableBytes); err == nil && len(dmi) > 0 {
		if mems, err := ParseSMBIOSMemoryModules(dmi); err == nil {
			return append([]contracts.ComponentV2{}, ComponentsFromSMBIOSMemory(mems)...)
		}
	}
	return []contracts.ComponentV2{}
}

// CollectLinuxComponents reads unprivileged sysfs attributes under sysRoot
// (normally "/sys"): /class/nvme/*/{model,device/vendor},
// /block/*/device/{vendor,model}, and
// /class/power_supply/*/{type,scope,manufacturer,model_name}. Serial numbers
// and EDID are never read; PCI vendor IDs are resolved only through the curated
// vendor table and are never emitted raw.
func CollectLinuxComponents(sysRoot string) []contracts.ComponentV2 {
	var out []contracts.ComponentV2
	appendComponent := func(c contracts.ComponentV2) {
		if len(out) < maxCollectedComponents {
			out = append(out, c)
		}
	}

	for _, c := range collectLinuxMemory(sysRoot) {
		appendComponent(c)
	}

	// NVMe controllers: /sys/class/nvme/*/model and optional PCI device/vendor
	// (mapped via curated table; never serial/subsysnqn/wwid).
	seenNVMe := map[string]bool{}
	for _, name := range sortedDirNames(filepath.Join(sysRoot, "class", "nvme")) {
		nvmeDir := filepath.Join(sysRoot, "class", "nvme", name)
		model := readSysfsString(filepath.Join(nvmeDir, "model"))
		if model == "" {
			continue
		}
		pciVendor := readSysfsString(filepath.Join(nvmeDir, "device", "vendor"))
		id, ok := safeComponentID("storage", name)
		if !ok {
			continue
		}
		if c, ok := ComponentFromStorage(id, StorageIdentity{Product: model, PCIVendorID: pciVendor, BusType: BusTypeNVMe}); ok {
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
// interval has passed. A failed or timed-out read returns the error with the
// last good slice (nil before the first success), so one bad read does not
// swap the inventory to the base collector's IDs and back.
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
			if out.err == nil {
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
		r.mu.Lock()
		last := append([]contracts.ComponentV2(nil), r.last...)
		r.mu.Unlock()
		if len(last) == 0 {
			last = nil
		}
		return last, out.err
	}
	return append([]contracts.ComponentV2(nil), out.comps...), nil
}
