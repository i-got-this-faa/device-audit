package telemetry

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

var ErrHardwareIdentityUnsupported = errors.New("hardware identity unsupported on this platform")
var unavailableSerial = contracts.HardwareSerial{Reason: "not_collected"}

func identityText(s string) string {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) || len(s) > 128 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return ""
	}
	return s
}
func incomplete(h *contracts.HardwareIdentityV1, kind string) {
	if !slices.Contains(h.IncompleteTypes, kind) {
		h.IncompleteTypes = append(h.IncompleteTypes, kind)
	}
}
func addPart(h *contracts.HardwareIdentityV1, p contracts.HardwarePart) {
	if len(h.Components) >= contracts.MaxIdentityComponents {
		incomplete(h, p.Type)
		return
	}
	p.Manufacturer = identityText(p.Manufacturer)
	p.Model = identityText(p.Model)
	p.PartNumber = identityText(p.PartNumber)
	h.Components = append(h.Components, p)
}

func firmwareIdentity(table []byte) contracts.HardwareIdentityV1 {
	absent := contracts.NewHardwareSerial("")
	h := contracts.HardwareIdentityV1{SchemaVersion: contracts.HardwareIdentityV1Version, Components: []contracts.HardwarePart{}, IncompleteTypes: []string{}, System: contracts.HardwareSystem{Serial: absent, BoardSerial: absent, ChassisSerial: absent}}
	dimm := 0
	err := walkSMBIOS(table, func(s smbiosStructure) {
		switch s.kind {
		case 1:
			h.System.Manufacturer = identityText(s.text(4))
			h.System.Model = identityText(s.text(5))
			h.System.Serial = contracts.NewHardwareSerial(s.text(7))
		case 2:
			h.System.BoardSerial = contracts.NewHardwareSerial(s.text(7))
		case 3:
			h.System.ChassisSerial = contracts.NewHardwareSerial(s.text(7))
		case 17:
			if len(s.formatted) < 14 {
				incomplete(&h, "memory")
				return
			}
			if binary.LittleEndian.Uint16(s.formatted[12:]) == 0 {
				return
			}
			p := contracts.HardwarePart{ID: fmt.Sprintf("memory:dimm-%d", dimm), Type: "memory", Serial: contracts.NewHardwareSerial(s.text(0x18)), Manufacturer: s.text(0x17), PartNumber: s.text(0x1a)}
			if len(s.formatted) > 0x12 {
				p.Model = moduleMemoryType(s.formatted[0x12])
			}
			if maker := normalizeMemoryManufacturer(p.Manufacturer); maker != "" {
				p.Manufacturer = maker
			}
			addPart(&h, p)
			dimm++
		}
	})
	if len(table) == 0 || err != nil {
		incomplete(&h, "memory")
		h.System = contracts.HardwareSystem{Serial: unavailableSerial, BoardSerial: unavailableSerial, ChassisSerial: unavailableSerial}
		h.Components = []contracts.HardwarePart{}
	}
	return h
}

func descriptorIdentity(id string, b []byte) (contracts.HardwarePart, error) {
	info, err := ParseStorageDeviceIdentity(b)
	if err != nil {
		return contracts.HardwarePart{}, err
	}
	serial := contracts.NewHardwareSerial("")
	if off := binary.LittleEndian.Uint32(b[24:]); off != 0 {
		limit := min(uint64(len(b)), uint64(binary.LittleEndian.Uint32(b[4:])))
		_, _, text, ok := descriptorCStringSpan(b[:limit], off)
		if ok {
			serial = contracts.NewHardwareSerial(text)
		} else {
			serial = unavailableSerial
		}
	}
	return storagePart(id, info, serial), nil
}

func storagePart(id string, info StorageIdentity, serial contracts.HardwareSerial) contracts.HardwarePart {
	c, _ := ComponentFromStorage(id, info)
	maker := info.Vendor
	if maker == "" {
		maker = c.Manufacturer
	}
	return contracts.HardwarePart{ID: id, Type: "storage", Manufacturer: maker, Model: info.Product, PartNumber: c.PartNumber, Serial: serial}
}
