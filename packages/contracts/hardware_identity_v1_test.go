package contracts

import (
	"os"
	"strings"
	"testing"
)

func TestHardwareIdentityStrict(t *testing.T) {
	valid, err := os.ReadFile("fixtures/hardware-identity/valid.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeHardwareIdentityV1(valid); err != nil {
		t.Fatal(err)
	}
	bad, err := os.ReadFile("fixtures/hardware-identity/invalid.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{string(bad), string(valid) + "{}", strings.Replace(string(valid), "placeholder", "", 1), strings.Replace(string(valid), "board_serial", "Board_serial", 1), strings.Replace(string(valid), `"type":`, `"type":"storage","type":`, 1), strings.Replace(string(valid), `"value": null,`, "", 1), strings.Replace(string(valid), `"model":`, `"TEST-123":`, 1)} {
		if _, err := DecodeHardwareIdentityV1([]byte(in)); err == nil || strings.Contains(err.Error(), "TEST-123") {
			t.Fatal("unsafe identity decode")
		}
	}
	for _, v := range []string{"To be filled by O.E.M.", "Default string", "None", "0000-000", "000000"} {
		if NewHardwareSerial(v).Reason != "placeholder" {
			t.Error("missed placeholder")
		}
	}
}
