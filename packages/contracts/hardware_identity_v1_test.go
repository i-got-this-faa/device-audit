package contracts

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	for _, in := range []string{
		string(bad), string(valid) + "{}",
		strings.Replace(string(valid), "placeholder", "", 1),
		strings.Replace(string(valid), "board_serial", "Board_serial", 1),
		strings.Replace(string(valid), `"type":`, `"type":"storage","type":`, 1),
		strings.Replace(string(valid), `"value": null,`, "", 1),
		strings.Replace(string(valid), `"model":`, `"TEST-123":`, 1),
		strings.Replace(string(valid), "TEST-123", strings.Repeat("x", 129), 1),
		strings.Replace(string(valid), "storage:disk-0", "battery:disk-0", 1),
	} {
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

func TestHardwareCanonicalOrderAndBounds(t *testing.T) {
	data, err := os.ReadFile("fixtures/hardware-identity/valid.json")
	if err != nil {
		t.Fatal(err)
	}
	h, err := DecodeHardwareIdentityV1(data)
	if err != nil {
		t.Fatal(err)
	}
	h.Components = append(h.Components, HardwarePart{ID: "memory:dimm-0", Type: "memory", Serial: NewHardwareSerial("")})
	h.IncompleteTypes = append(h.IncompleteTypes, "battery")
	first, err := h.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	h.Components[0], h.Components[1] = h.Components[1], h.Components[0]
	h.IncompleteTypes[0], h.IncompleteTypes[1] = h.IncompleteTypes[1], h.IncompleteTypes[0]
	second, err := h.Canonical()
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal("order changed identity")
	}
	h.Components[1] = h.Components[0]
	if h.Validate() == nil {
		t.Fatal("duplicate ID")
	}
	h.Components = make([]HardwarePart, MaxIdentityComponents+1)
	for i := range h.Components {
		h.Components[i] = HardwarePart{ID: fmt.Sprintf("storage:disk-%d", i), Type: "storage", Serial: NewHardwareSerial("")}
	}
	if h.Validate() == nil {
		t.Fatal("accepted too many parts")
	}
}

func TestHardwareIdentityV1Vectors(t *testing.T) {
	data, err := os.ReadFile("fixtures/hardware-identity/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalogue struct {
		Vectors []struct {
			Name    string
			Payload json.RawMessage
			Valid   bool
		}
	}
	if err := json.Unmarshal(data, &catalogue); err != nil {
		t.Fatal(err)
	}
	for _, v := range catalogue.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			if _, err := DecodeHardwareIdentityV1(v.Payload); (err == nil) != v.Valid {
				t.Fatalf("expected valid=%v", v.Valid)
			}
		})
	}
}
