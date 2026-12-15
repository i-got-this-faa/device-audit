package telemetry

import (
	"errors"
	"regexp"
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
	"": true, "to be filled by o e m": true, "filled by o e m": true, "to be filled": true,
	"system manufacturer": true, "system product name": true, "system version": true,
	"chassis manufacturer": true, "baseboard manufacturer": true,
	"module manufacturer": true, "dimm manufacturer": true, "manufacturer": true,
	"product name": true, "model name": true, "part number": true, "partnum": true,
	"default string": true, "default": true, "not applicable": true, "not specified": true,
	"not present": true, "not available": true, "no dimm": true, "n a": true, "na": true,
	"none": true, "null": true, "nil": true, "oem": true, "o e m": true,
	"unknown": true, "undefined": true, "unspecified": true, "unavailable": true,
	"unassigned": true, "unpopulated": true, "invalid": true, "empty": true,
	"dummy": true, "placeholder": true, "generic": true, "tbd": true, "tba": true,
	"x x": true,
}

var (
	placeholderPattern = regexp.MustCompile(`^(undefined|unspecified|unavailable|unassigned|unpopulated|unknown|default|placeholder|generic|oem|o e m|none|invalid|empty|dummy|manufacturer|partnum|part number|no dimm|n a|tbd|tba)([ -]?[0-9]+)?$`)

	// Raw source identifier checks run BEFORE cleanLabel strips punctuation
	// (such as ':', '.', '/', '_') so identifier-shaped firmware strings like
	// AB.CD.EF.01.23.45, AB:CD:EF:01:23:45, SN5ZX9K2, S/N5ZX9K2, UNDEFINED-1,
	// UUIDs or PCI IDs cannot leak into either part_number or model.
	sourceHexLiteral      = regexp.MustCompile(`(?i)^0x[0-9a-f]+$`)
	sourcePureHex         = regexp.MustCompile(`(?i)^[0-9a-f]([:./_-]?[0-9a-f]){7,}$`)
	sourceLongHexRun      = regexp.MustCompile(`(?i)[0-9a-f]([:./_-]?[0-9a-f]){9}`)
	sourceHexToken        = regexp.MustCompile(`(?i)(^|[\s:./_-])[0-9a-f]{8,}([\s:./_-]|$)`)
	sourceHexPair         = regexp.MustCompile(`(?i)(^|[\s:./_-])[0-9a-f]{4,}[:./_-][0-9a-f]{4,}([\s:./_-]|$)`)
	sourceHexQuad         = regexp.MustCompile(`(?i)(^|[\s:./_-])([0-9a-f]{2,}[:./_-]){3}[0-9a-f]{2,}([\s:./_-]|$)`)
	sourceHexSextet       = regexp.MustCompile(`(?i)(^|[\s:./_-])([0-9a-f]{1,2}[:./_-]){5}[0-9a-f]{1,2}([\s:./_-]|$)`)
	sourceUUIDShape       = regexp.MustCompile(`(?i)(^|[\s:./_-])[a-z0-9]{8}[:./_-][a-z0-9]{4}[:./_-][a-z0-9]{4}[:./_-][a-z0-9]{4}[:./_-][a-z0-9]{12}([\s:./_-]|$)`)
	sourceDigitRun        = regexp.MustCompile(`[0-9]([:./_-]?[0-9]){6}`)
	sourceIdentifierToken = regexp.MustCompile(`(?i)(^|[\s:./_\\-])((desktop|laptop|workstation|host|pc|win)[:./_-][a-z0-9]+|serial|uuid|guid|mac|hostname|asset|service[\s:./_-]?tag|s[:./_-]n[a-z0-9]*|sn([a-z0-9]*[0-9][a-z0-9]*)?|(imei|meid|udid|wwid|wwn)[a-z0-9]*|eui|naa|nqn|iqn|pci|ven|vid|pid|subsys|acpi|pnp)([\s:./_\\-]|$)`)
	sourceIdentifierWord  = regexp.MustCompile(`(?i)(s[:./_-]?e[:./_-]?r[:./_-]?i[:./_-]?a[:./_-]?l|u[:./_-]?u[:./_-]?i[:./_-]?d|g[:./_-]?u[:./_-]?i[:./_-]?d|h[:./_-]?o[:./_-]?s[:./_-]?t[:./_-]?n[:./_-]?a[:./_-]?m[:./_-]?e|a[:./_-]?s[:./_-]?s[:./_-]?e[:./_-]?t|s[:./_-]?e[:./_-]?r[:./_-]?v[:./_-]?i[:./_-]?c[:./_-]?e[:./_-]?t[:./_-]?a[:./_-]?g|p[:./_-]?a[:./_-]?r[:./_-]?t[:./_-]?n[:./_-]?u[:./_-]?m|t[:./_-]?o[:./_-]?b[:./_-]?e[:./_-]?f[:./_-]?i[:./_-]?l[:./_-]?l[:./_-]?e[:./_-]?d)`)
)

// isIdentifierShapedSource reports whether a raw catalog source string carries
// a serial, MAC, UUID, hardware bus ID, or punctuated identifier shape. Callers
// must reject matching source values before deriving part_number, model, or
// manufacturer so punctuation normalization cannot mask an identifier.
func isIdentifierShapedSource(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, "@") || strings.Contains(trimmed, "://") {
		return true
	}
	return sourceHexLiteral.MatchString(trimmed) ||
		sourcePureHex.MatchString(trimmed) ||
		sourceLongHexRun.MatchString(trimmed) ||
		sourceHexToken.MatchString(trimmed) ||
		sourceHexPair.MatchString(trimmed) ||
		sourceHexQuad.MatchString(trimmed) ||
		sourceHexSextet.MatchString(trimmed) ||
		sourceUUIDShape.MatchString(trimmed) ||
		sourceDigitRun.MatchString(trimmed) ||
		sourceIdentifierToken.MatchString(trimmed) ||
		sourceIdentifierWord.MatchString(trimmed)
}

func isPlaceholderLabel(cleaned string) bool {
	normalized := strings.ReplaceAll(cleaned, "-", " ")
	return placeholderLabels[normalized] || placeholderPattern.MatchString(normalized)
}

var makerSuffixes = map[string]bool{
	"inc": true, "corporation": true, "corp": true, "co": true, "ltd": true, "limited": true,
	"llc": true, "gmbh": true, "computer": true, "company": true, "technology": true, "technologies": true, "international": true,
}

var makerAliases = map[string]string{"hewlett packard": "hp", "asustek": "asus", "micro star": "msi"}

// cleanLabel lowercases and keeps letters, digits and inner hyphens, with
// other punctuation as single spaces. Identifier-shaped raw source values and
// firmware placeholders are rejected before normalization.
func cleanLabel(value string) string {
	if isIdentifierShapedSource(value) {
		return ""
	}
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
	if isPlaceholderLabel(value) {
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
	err := walkSMBIOS(table, func(s smbiosStructure) {
		if seen[s.kind] {
			return
		}
		seen[s.kind] = true
		switch s.kind {
		case 0:
			system.BIOSDate = s.text(8)
		case 1:
			safe := func(at int) string {
				if at >= len(s.formatted) {
					return ""
				}
				for _, private := range []int{7, 0x19} {
					if private < len(s.formatted) && s.formatted[at] == s.formatted[private] {
						return ""
					}
				}
				return s.text(at)
			}
			system.Manufacturer, system.Product, system.Version = safe(4), safe(5), safe(6)
		case 3:
			if len(s.formatted) > 5 {
				system.Chassis = int(s.formatted[5] & 0x7f)
			}
		}
	})
	return system, err
}

// smbiosStructure is one structure of a table: the formatted area, header
// included, so field offsets match the SMBIOS specification, and its strings.
type smbiosStructure struct {
	kind      byte
	formatted []byte
	strs      []string
}

// text returns the trimmed string a formatted-area byte at offset names, or
// "" when the offset is outside the structure or the string is absent.
func (s smbiosStructure) text(at int) string {
	if at >= len(s.formatted) || s.formatted[at] == 0 || int(s.formatted[at]) > len(s.strs) {
		return ""
	}
	return strings.TrimSpace(s.strs[s.formatted[at]-1])
}

// walkSMBIOS visits every structure up to the end-of-table structure (127).
// Structures before a malformed one are still visited; the walk then stops
// with errSMBIOSTable.
func walkSMBIOS(table []byte, visit func(smbiosStructure)) error {
	for offset := 0; offset+4 <= len(table); {
		kind, length := table[offset], int(table[offset+1])
		if length < 4 || offset+length > len(table) {
			return errSMBIOSTable
		}
		formatted := table[offset : offset+length]
		var strs []string
		end := offset + length
		for {
			next := indexZero(table, end)
			if next < 0 {
				return errSMBIOSTable
			}
			if next == end {
				// An empty string ends the set; a set with no strings is two zeros.
				if len(strs) == 0 {
					if next+1 >= len(table) || table[next+1] != 0 {
						return errSMBIOSTable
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
		visit(smbiosStructure{kind: kind, formatted: formatted, strs: strs})
		if kind == 127 {
			break
		}
		offset = end
	}
	return nil
}

func indexZero(data []byte, from int) int {
	for i := from; i < len(data); i++ {
		if data[i] == 0 {
			return i
		}
	}
	return -1
}
