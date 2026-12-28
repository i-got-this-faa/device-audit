package contracts

import (
	"encoding/json"
	"testing"
)

func TestNormalizePartNumberTable(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
		ok   bool
	}{
		// Real catalog RAM and storage MPNs (with '.', '/', '-').
		{name: "samsung ram hyphen", raw: "M471A1K43DB1-CWE", want: "M471A1K43DB1-CWE", ok: true},
		{name: "sk hynix ram hyphen", raw: "HMA81GS6DJR8N-XN", want: "HMA81GS6DJR8N-XN", ok: true},
		{name: "crucial ram dot", raw: "CT16G4SFRA32A.M8FR", want: "CT16G4SFRA32A.M8FR", ok: true},
		{name: "kingston ram slash", raw: "KVR32S22S8/16", want: "KVR32S22S8/16", ok: true},
		{name: "kingston fury slash", raw: "KF432S20IB/16", want: "KF432S20IB/16", ok: true},
		{name: "micron ddr5 long token", raw: "MTC4C10163S1SC48BA1", want: "MTC4C10163S1SC48BA1", ok: true},
		{name: "corsair vengeance", raw: "CMSX16GX4M1A3200C22", want: "CMSX16GX4M1A3200C22", ok: true},
		{name: "samsung nvme product id", raw: "MZVL2512HCJQ-00B00", want: "MZVL2512HCJQ-00B00", ok: true},
		{name: "micron nvme product id", raw: "MTFDKBA512TFH-1BC1AABHA", want: "MTFDKBA512TFH-1BC1AABHA", ok: true},
		{name: "seagate sata model", raw: "ST1000LM048-2E7172", want: "ST1000LM048-2E7172", ok: true},
		{name: "wd nvme product id", raw: "WDS500G3X0C-00SJG0", want: "WDS500G3X0C-00SJG0", ok: true},
		{name: "short catalog code", raw: "PM9A3", want: "PM9A3", ok: true},
		{name: "trims and uppercases", raw: " \tkvr32s22s8/16 \n", want: "KVR32S22S8/16", ok: true},

		// Syntax and length rejections.
		{name: "empty", raw: "", ok: false},
		{name: "too short", raw: "A1", ok: false},
		{name: "letters only placeholder", raw: "UNKNOWN", ok: false},
		{name: "digits only serial", raw: "123456", ok: false},
		{name: "internal spaces", raw: "Samsung SSD 980 PRO 1TB", ok: false},
		{name: "underscore rejected", raw: "WD_BLACK_SN850X", ok: false},
		{name: "colon rejected", raw: "AB:CD:EF:01:23:45", ok: false},
		{name: "leading dot", raw: ".CT16G4SFRA32A", ok: false},
		{name: "trailing slash", raw: "KVR32S22S8/", ok: false},
		{name: "repeated separator", raw: "M471A1K43DB1--CWE", ok: false},
		{name: "mixed adjacent separators", raw: "M471A1K43DB1./CWE", ok: false},
		{name: "control character", raw: "KVR32S22S8\x00/16", ok: false},
		{name: "non-ascii", raw: "KVR32S22S8/16é", ok: false},
		{name: "opaque 25-char token", raw: "M1234567890ABCDEFGHIJKLMN", ok: false},

		// MAC addresses and punctuation-separated MAC bypasses.
		{name: "dotted MAC bypass", raw: "AB.CD.EF.01.23.45", ok: false},
		{name: "dashed MAC", raw: "AA-BB-CC-DD-EE-FF", ok: false},
		{name: "slashed MAC", raw: "AA/BB/CC/DD/EE/FF", ok: false},
		{name: "mixed punctuation MAC bypass", raw: "AB.CD-EF/01.23-45", ok: false},
		{name: "cisco MAC dotted", raw: "AABB.CCDD.EEFF", ok: false},
		{name: "eui-64 dotted", raw: "00.11.22.33.44.55.66.77", ok: false},
		{name: "prefixed dotted MAC bypass", raw: "M-AB.CD.EF.01.23.45", ok: false},
		{name: "prefixed single-char hex sextet", raw: "M-A.B.C.D.E.F.0.1", ok: false},

		// UUIDs and punctuation-separated UUID bypasses.
		{name: "canonical UUID", raw: "550e8400-e29b-41d4-a716-446655440000", ok: false},
		{name: "dotted UUID bypass", raw: "550E8400.E29B.41D4.A716.446655440000", ok: false},
		{name: "slashed UUID bypass", raw: "550E8400/E29B/41D4/A716/446655440000", ok: false},
		{name: "mixed punctuation UUID bypass", raw: "550E8400.E29B/41D4-A716.446655440000", ok: false},
		{name: "prefixed UUID bypass", raw: "DEV-550E8400-E29B-41D4-A716-446655440000", ok: false},
		{name: "non-hex UUID shape", raw: "ZZZZ1234.YYYY/XXXX-WWWW.VVVVVVVVVVVV", ok: false},

		// Long hex, PCI IDs, and punctuated hex bypasses.
		{name: "8-char pure hex", raw: "0A1B2C3D", ok: false},
		{name: "16-char pure hex", raw: "0123456789ABCDEF", ok: false},
		{name: "dotted 8-char hex", raw: "DE.AD.BE.EF", ok: false},
		{name: "slashed 8-char hex", raw: "DEAD/BEEF", ok: false},
		{name: "pci vendor device dash", raw: "10DE-25A2", ok: false},
		{name: "pci vendor device slash", raw: "10DE/25A2", ok: false},
		{name: "pci vendor device dot", raw: "10DE.25A2", ok: false},
		{name: "pci ven dev token", raw: "PCI/8086/1234", ok: false},
		{name: "prefixed 8-char hex token", raw: "M-DEADBEEF", ok: false},
		{name: "prefixed hex pair bypass", raw: "M-A1B2.C3D4", ok: false},
		{name: "prefixed hex quad bypass", raw: "X-AB.CD.EF.01", ok: false},
		{name: "prefixed ipv4 bypass", raw: "X-12.34.56.78", ok: false},
		{name: "prefixed 10-char hex run across dots", raw: "M-DE.AD.BE.EF.01", ok: false},

		// Serials, phone/SSN, hostnames and keyword bypasses.
		{name: "7 consecutive digits", raw: "A1234567", ok: false},
		{name: "dotted phone/serial bypass", raw: "P-123.456.7890", ok: false},
		{name: "dotted SSN bypass", raw: "P-123.45.6789", ok: false},
		{name: "slashed 8-digit serial bypass", raw: "P-1234/5678", ok: false},
		{name: "serial prefix", raw: "SERIAL-1234", ok: false},
		{name: "sn dash prefix", raw: "SN-12345", ok: false},
		{name: "sn concatenated serial", raw: "SN5ZX9K2", ok: false},
		{name: "s/n concatenated serial", raw: "S/N5ZX9K2", ok: false},
		{name: "s/n prefix", raw: "S/N-12345", ok: false},
		{name: "s.n. prefix", raw: "S.N.12345", ok: false},
		{name: "undefined hyphen placeholder", raw: "UNDEFINED-1", ok: false},
		{name: "undefined concatenated placeholder", raw: "UNDEFINED1", ok: false},
		{name: "unspecified placeholder", raw: "UNSPECIFIED-2", ok: false},
		{name: "no-dimm placeholder", raw: "NO-DIMM-1", ok: false},
		{name: "n/a placeholder", raw: "N/A-1", ok: false},
		{name: "imei concatenated", raw: "IMEI12345", ok: false},
		{name: "punctuated serial keyword bypass", raw: "S.E.R.I.A.L-123", ok: false},
		{name: "punctuated uuid keyword bypass", raw: "U.U.I.D-1234", ok: false},
		{name: "partnum placeholder", raw: "PartNum0", ok: false},
		{name: "desktop hostname", raw: "DESKTOP-4F2K9QZ", ok: false},
		{name: "dotted desktop hostname", raw: "DESKTOP.4F2K9QZ", ok: false},
		{name: "asset tag", raw: "ASSET-9012", ok: false},
		{name: "service tag", raw: "SERVICE.TAG-99", ok: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizePartNumber(tc.raw)
			if (err == nil) != tc.ok {
				t.Fatalf("NormalizePartNumber(%q) = (%q, %v), want ok=%v", tc.raw, got, err, tc.ok)
			}
			if tc.ok && got != tc.want {
				t.Fatalf("NormalizePartNumber(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			if tc.ok {
				if err := validatePartNumber(got); err != nil {
					t.Fatalf("validatePartNumber(%q) rejected normalized value: %v", got, err)
				}
			}
		})
	}
}

func TestComponentV2PartNumberJSONValidation(t *testing.T) {
	var ok ComponentV2
	if err := json.Unmarshal([]byte(`{"id":"memory:dimm-0","type":"memory","manufacturer":"crucial","model":"ddr4 16384 mib 3200 mts","part_number":"CT16G4SFRA32A.M8FR"}`), &ok); err != nil {
		t.Fatalf("valid component rejected: %v", err)
	}
	if ok.PartNumber != "CT16G4SFRA32A.M8FR" {
		t.Fatalf("PartNumber = %q, want CT16G4SFRA32A.M8FR", ok.PartNumber)
	}

	// Lowercase wire part_number must fail strict wire validation (callers must normalize first).
	for _, raw := range []string{
		`{"id":"memory:dimm-0","type":"memory","part_number":"ct16g4sfra32a.m8fr"}`,
		`{"id":"memory:dimm-0","type":"memory","part_number":"AB.CD.EF.01.23.45"}`,
		`{"id":"memory:dimm-0","type":"memory","part_number":null}`,
		`{"id":"memory:dimm-0","type":"memory","part_number":""}`,
		`{"id":"memory:dimm-0","type":"memory","model":"Example CPU","part_number":"KVR32S22S8/16"}`,
	} {
		var c ComponentV2
		if err := json.Unmarshal([]byte(raw), &c); err == nil {
			t.Errorf("UnmarshalJSON accepted invalid component %s", raw)
		}
	}
}

func TestControllerCapabilitiesHeader(t *testing.T) {
	header := FormatCapabilitiesHeader(ControllerCapabilities()...)
	want := CapabilityComponentPartNumber + ", " + CapabilityInstallerTokenRequestV2 + ", " + CapabilityInstallerDeviceNameV1 + ", " + CapabilityHardwareIdentityV1 + ", " + CapabilityStartupV1
	if header != want {
		t.Fatalf("header = %q, want %q", header, want)
	}
	if !HasCapabilityHeader(header, CapabilityComponentPartNumber) {
		t.Fatal("expected component_part_number capability")
	}
	if !HasCapabilityHeader(header, CapabilityInstallerTokenRequestV2) {
		t.Fatal("expected installer_token_request_v2 capability")
	}
	if !HasCapabilityHeader("other_cap, component_part_number , another", CapabilityComponentPartNumber) {
		t.Fatal("expected capability match")
	}
	if !HasCapabilityHeader("component_part_number, installer_token_request_v2", CapabilityInstallerTokenRequestV2) {
		t.Fatal("expected installer_token_request_v2 match")
	}
	if HasCapabilityHeader("component_part_number_v2", CapabilityComponentPartNumber) {
		t.Fatal("substring must not match distinct capability token")
	}
	if HasCapabilityHeader("installer_token_request_v20", CapabilityInstallerTokenRequestV2) {
		t.Fatal("substring must not match distinct installer capability token")
	}
	if HasCapabilityHeader("component_part_number", CapabilityInstallerTokenRequestV2) {
		t.Fatal("unrelated capability must not satisfy installer_token_request_v2")
	}
	if HasCapabilityHeader("", CapabilityComponentPartNumber) || HasCapabilityHeader("", CapabilityInstallerTokenRequestV2) {
		t.Fatal("empty header must not match")
	}
	parsed := ParseCapabilitiesHeader("component_part_number", " installer_token_request_v2, component_part_number ")
	if len(parsed) != 2 || parsed[0] != CapabilityComponentPartNumber || parsed[1] != CapabilityInstallerTokenRequestV2 {
		t.Fatalf("multi-header parse = %v, want [%s %s]", parsed, CapabilityComponentPartNumber, CapabilityInstallerTokenRequestV2)
	}
}
