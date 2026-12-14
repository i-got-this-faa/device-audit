package telemetry

import (
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// smbiosBytes builds one structure: header, formatted bytes, then strings.
func smbiosBytes(kind byte, formatted []byte, strs ...string) []byte {
	out := append([]byte{kind, byte(4 + len(formatted)), 0, 0}, formatted...)
	if len(strs) == 0 {
		return append(out, 0, 0)
	}
	for _, s := range strs {
		out = append(append(out, s...), 0)
	}
	return append(out, 0)
}

func TestParseSMBIOSReadsBIOSSystemAndChassis(t *testing.T) {
	var table []byte
	// Type 0: vendor=1, version=2, start segment, release date string index 3 at offset 8.
	table = append(table, smbiosBytes(0, []byte{1, 2, 0, 0, 3, 0}, "Dell Inc.", "1.12.0", "03/14/2023")...)
	// A structure without strings must not end the walk.
	table = append(table, smbiosBytes(32, []byte{0, 0, 0, 0, 0, 0})...)
	// Type 1: manufacturer, product, no version, serial (offset 7) which is never kept.
	table = append(table, smbiosBytes(1, []byte{1, 2, 0, 3}, "Dell Inc.", "Latitude 7440", "SN-ABC123")...)
	table = append(table, smbiosBytes(3, []byte{1, 0x8a}, "Dell Inc.")...) // lock bit set, type 10 notebook
	table = append(table, smbiosBytes(1, []byte{1, 2}, "Second", "Ignored")...)
	table = append(table, smbiosBytes(127, nil)...)
	system, err := ParseSMBIOS(table)
	want := SMBIOSSystem{Manufacturer: "Dell Inc.", Product: "Latitude 7440", BIOSDate: "03/14/2023", Chassis: 10}
	if err != nil || system != want {
		t.Fatalf("system=%+v err=%v", system, err)
	}
	for _, bad := range [][]byte{{1, 2, 0, 0}, {1, 40, 0, 0, 1}, append(smbiosBytes(1, []byte{1}, "x")[:6], 'y')} {
		if _, err := ParseSMBIOS(bad); err == nil {
			t.Fatalf("malformed table %v parsed", bad)
		}
	}
	// Type 1 where Product index aliases SerialNumber index (both index 2) must drop Product.
	aliased := append(smbiosStructure(1, []byte{1, 2, 0, 2}, "Dell Inc.", "SER-ALIASED-123"), smbiosStructure(127, nil)...)
	if got, err := ParseSMBIOS(aliased); err != nil || got.Manufacturer != "Dell Inc." || got.Product != "" {
		t.Fatalf("aliased Type 1 = (%+v, %v), want empty Product", got, err)
	}
}

func TestEDIDYear(t *testing.T) {
	edid := make([]byte, 128)
	copy(edid, []byte{0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0})
	edid[16], edid[17] = 13, 34
	if got := EDIDYear(edid); got != 2024 {
		t.Fatalf("year=%d", got)
	}
	edid[0] = 1
	if EDIDYear(edid) != 0 || EDIDYear(edid[:64]) != 0 {
		t.Fatal("invalid EDID produced a year")
	}
}

func TestProfileFromSMBIOSNormalizesCatalogLabels(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		system SMBIOSSystem
		want   *contracts.HardwareProfileV1
	}{
		{"dell", SMBIOSSystem{Manufacturer: "Dell Inc.", Product: "Latitude 7440", BIOSDate: "03/14/2023", Chassis: 10},
			&contracts.HardwareProfileV1{Manufacturer: "dell", Model: "latitude 7440", ManufactureYear: 2023, HardwareClass: "laptop"}},
		{"lenovo uses version", SMBIOSSystem{Manufacturer: "LENOVO", Product: "20XWS0AB00", Version: "ThinkPad T14 Gen 2a", BIOSDate: "11/02/2021", Chassis: 10},
			&contracts.HardwareProfileV1{Manufacturer: "lenovo", Model: "thinkpad t14 gen 2a", ManufactureYear: 2021, HardwareClass: "laptop"}},
		{"hp drops repeated maker", SMBIOSSystem{Manufacturer: "HP", Product: "HP EliteBook 840 G8 Notebook PC", BIOSDate: "09/01/21", Chassis: 10},
			&contracts.HardwareProfileV1{Manufacturer: "hp", Model: "elitebook 840 g8 notebook pc", ManufactureYear: 2021, HardwareClass: "laptop"}},
		// A 2026 firmware update on a 2024 machine: the panel date wins.
		{"asus updated firmware", SMBIOSSystem{Manufacturer: "ASUSTeK COMPUTER INC.", Product: "ASUS Vivobook 16 V3607VU_V3607VU", BIOSDate: "04/29/2026", Chassis: 10, ComponentYear: 2024},
			&contracts.HardwareProfileV1{Manufacturer: "asus", Model: "vivobook 16 v3607vu", ManufactureYear: 2024, HardwareClass: "laptop"}},
		{"component year newer than firmware", SMBIOSSystem{Manufacturer: "Dell Inc.", BIOSDate: "03/14/2022", ComponentYear: 2024},
			&contracts.HardwareProfileV1{Manufacturer: "dell", ManufactureYear: 2022}},
		{"alias and desktop", SMBIOSSystem{Manufacturer: "Hewlett-Packard", Product: "HP Z240 Tower Workstation", Chassis: 7},
			&contracts.HardwareProfileV1{Manufacturer: "hp", Model: "z240 tower workstation", HardwareClass: "desktop"}},
		{"placeholders", SMBIOSSystem{Manufacturer: "To Be Filled By O.E.M.", Product: "System Product Name", BIOSDate: "13/45/2099", Chassis: 2}, nil},
		{"padded undefined placeholders", SMBIOSSystem{Manufacturer: "  Undefined   ", Product: "  UNDEFINED-1  "}, nil},
		{"identifier-like model is dropped", SMBIOSSystem{Manufacturer: "Acme", Product: "DESKTOP-4F2K9QZ"},
			&contracts.HardwareProfileV1{Manufacturer: "acme"}},
		{"dotted MAC model is dropped", SMBIOSSystem{Manufacturer: "Acme", Product: "AB.CD.EF.01.23.45"},
			&contracts.HardwareProfileV1{Manufacturer: "acme"}},
		{"future firmware year is dropped", SMBIOSSystem{Manufacturer: "Dell Inc.", BIOSDate: "01/01/2030"},
			&contracts.HardwareProfileV1{Manufacturer: "dell"}},
		{"macos laptop", SMBIOSFromDarwinModel("MacBookPro18,3\x00"),
			&contracts.HardwareProfileV1{Manufacturer: "apple", Model: "macbookpro18 3", HardwareClass: "laptop"}},
		{"macos desktop", SMBIOSFromDarwinModel("Macmini9,1"),
			&contracts.HardwareProfileV1{Manufacturer: "apple", Model: "macmini9 1", HardwareClass: "desktop"}},
		{"macos unified id", SMBIOSFromDarwinModel("Mac14,2"),
			&contracts.HardwareProfileV1{Manufacturer: "apple", Model: "mac14 2"}},
	} {
		got := ProfileFromSMBIOS(tc.system, now)
		if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("%s: got %+v want %+v", tc.name, got, tc.want)
		}
		if got != nil && got.Validate() != nil {
			t.Errorf("%s: invalid profile %+v", tc.name, got)
		}
	}
}
