package telemetry

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// SMBIOSSystem holds the firmware strings and component dates a hardware
// profile is built from. It never holds serial number, UUID, SKU or asset tag
// fields.
type SMBIOSSystem struct {
	Manufacturer string // type 1 manufacturer
	Product      string // type 1 product name
	Version      string // type 1 version
	BIOSDate     string // type 0 release date, MM/DD/YYYY
	Chassis      int    // type 3 chassis type, 0 when absent
	// ComponentYear is the earliest manufacture year of a built-in part made
	// with the machine: the internal panel's EDID or the battery. 0 when none.
	ComponentYear int
}

// HardwareProfile reads this machine's firmware tables and returns the
// profile reported at enrollment, or nil when nothing usable is present.
func HardwareProfile(now time.Time) *contracts.HardwareProfileV1 {
	system, err := readSMBIOS()
	if err != nil {
		return nil
	}
	return ProfileFromSMBIOS(system, now)
}

var placeholderLabels = map[string]bool{
	"": true, "to be filled by o e m": true, "system manufacturer": true, "system product name": true,
	"system version": true, "default string": true, "not applicable": true, "not specified": true,
	"none": true, "oem": true, "o e m": true, "unknown": true, "invalid": true, "x x": true,
}

var makerSuffixes = map[string]bool{
	"inc": true, "corporation": true, "corp": true, "co": true, "ltd": true, "limited": true,
	"llc": true, "gmbh": true, "computer": true, "company": true, "technology": true, "technologies": true, "international": true,
}

var makerAliases = map[string]string{"hewlett packard": "hp", "asustek": "asus", "micro star": "msi"}

// cleanLabel lowercases and keeps letters, digits and inner hyphens, with
// other punctuation as single spaces. Hyphens stay so the contract still sees
// hostname-shaped values such as desktop-4f2k9qz.
func cleanLabel(value string) string {
	value = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return ' '
	}, value)
	var words []string
	for _, field := range strings.Fields(value) {
		if word := strings.Join(strings.FieldsFunc(field, func(r rune) bool { return r == '-' }), "-"); word != "" {
			words = append(words, word)
		}
	}
	value = strings.Join(words, " ")
	if placeholderLabels[strings.ReplaceAll(value, "-", " ")] {
		return ""
	}
	return value
}

func maker(value string) string {
	words := strings.Fields(cleanLabel(value))
	for len(words) > 1 && makerSuffixes[words[len(words)-1]] {
		words = words[:len(words)-1]
	}
	label := strings.Join(words, " ")
	if alias, ok := makerAliases[strings.ReplaceAll(label, "-", " ")]; ok {
		return alias
	}
	return label
}

// ProfileFromSMBIOS keeps only fields that pass the catalog label rules.
func ProfileFromSMBIOS(system SMBIOSSystem, now time.Time) *contracts.HardwareProfileV1 {
	var profile contracts.HardwareProfileV1
	profile.Manufacturer = catalogLabel(maker(system.Manufacturer))
	model := cleanLabel(system.Product)
	// Lenovo reports its machine type as the product and the model name as the version.
	if profile.Manufacturer == "lenovo" && cleanLabel(system.Version) != "" {
		model = cleanLabel(system.Version)
	}
	if profile.Manufacturer != "" {
		model = strings.TrimPrefix(model, profile.Manufacturer+" ")
	}
	profile.Model = catalogLabel(strings.Join(slices.Compact(strings.Fields(model)), " "))
	profile.ManufactureYear = buildYear(now, system.ComponentYear, biosYear(system.BIOSDate))
	profile.HardwareClass = chassisClass(system.Chassis)
	if profile == (contracts.HardwareProfileV1{}) || profile.Validate() != nil {
		return nil
	}
	return &profile
}

func catalogLabel(value string) string {
	label, err := contracts.NormalizeHardwareLabel(value)
	if err != nil {
		return ""
	}
	return label
}

// buildYear estimates the manufacture year as the earliest plausible date. A
// firmware update moves the BIOS date later, so it only bounds the estimate.
func buildYear(now time.Time, years ...int) int {
	earliest := 0
	for _, year := range years {
		if year >= 1990 && year <= now.UTC().Year() && year <= contracts.MaxHardwareYear && (earliest == 0 || year < earliest) {
			earliest = year
		}
	}
	return earliest
}

func biosYear(date string) int {
	parts := strings.Split(strings.TrimSpace(date), "/")
	if len(parts) != 3 {
		return 0
	}
	year, err := strconv.Atoi(parts[2])
	if err != nil {
		return 0
	}
	if len(parts[2]) == 2 {
		year += 2000
	}
	return year
}

// EDIDYear returns the manufacture year (or model year) in an EDID block.
func EDIDYear(edid []byte) int {
	header := []byte{0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0}
	if len(edid) < 128 || !slices.Equal(edid[:8], header) || edid[17] == 0 {
		return 0
	}
	return 1990 + int(edid[17])
}

// SMBIOSFromDarwinModel builds an SMBIOSSystem from macOS sysctl hw.model
// (such as "MacBookPro18,3" or "Macmini9,1").
func SMBIOSFromDarwinModel(model string) SMBIOSSystem {
	model = strings.TrimSpace(strings.TrimRight(model, "\x00"))
	if model == "" {
		return SMBIOSSystem{}
	}
	lower := strings.ToLower(model)
	var chassis int
	switch {
	case strings.HasPrefix(lower, "macbook"):
		chassis = 10
	case strings.HasPrefix(lower, "imac"), strings.HasPrefix(lower, "macmini"), strings.HasPrefix(lower, "macpro"), strings.HasPrefix(lower, "macstudio"):
		chassis = 3
	case strings.HasPrefix(lower, "xserve"):
		chassis = 17
	}
	return SMBIOSSystem{
		Manufacturer: "Apple Inc.",
		Product:      model,
		Chassis:      chassis,
	}
}

// chassisClass maps SMBIOS 3.x chassis types to the inventory hardware classes.
func chassisClass(chassis int) string {
	switch chassis {
	case 8, 9, 10, 11, 14, 30, 31, 32:
		return "laptop"
	case 3, 4, 5, 6, 7, 13, 15, 16, 24, 35, 36:
		return "desktop"
	case 17, 23, 25, 28:
		return "server"
	}
	return ""
}

var errSMBIOSTable = errors.New("malformed SMBIOS table")

// ParseSMBIOS reads the first BIOS (0), system (1) and chassis (3) structures
// from a raw SMBIOS structure table.
func ParseSMBIOS(table []byte) (SMBIOSSystem, error) {
	var system SMBIOSSystem
	seen := map[byte]bool{}
	for offset := 0; offset+4 <= len(table); {
		kind, length := table[offset], int(table[offset+1])
		if length < 4 || offset+length > len(table) {
			return system, errSMBIOSTable
		}
		formatted := table[offset : offset+length]
		var strs []string
		end := offset + length
		for {
			next := indexZero(table, end)
			if next < 0 {
				return system, errSMBIOSTable
			}
			if next == end {
				// An empty string ends the set; a set with no strings is two zeros.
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
		if !seen[kind] {
			seen[kind] = true
			switch kind {
			case 0:
				system.BIOSDate = text(8)
			case 1:
				system.Manufacturer, system.Product, system.Version = text(4), text(5), text(6)
			case 3:
				if length > 5 {
					system.Chassis = int(formatted[5] & 0x7f)
				}
			}
		}
		if kind == 127 {
			break
		}
		offset = end
	}
	return system, nil
}

func indexZero(data []byte, from int) int {
	for i := from; i < len(data); i++ {
		if data[i] == 0 {
			return i
		}
	}
	return -1
}
