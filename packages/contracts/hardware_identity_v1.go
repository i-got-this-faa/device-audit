package contracts

import (
	"cmp"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	HardwareIdentityV1Version = "device-audit.hardware-identity.v1"
	MaxHardwareIdentityBytes  = 512 << 10
	MaxIdentityComponents     = 128
)

type HardwareSerial struct {
	Value  *string `json:"value"`
	Reason string  `json:"reason"`
}
type HardwareSystem struct {
	Manufacturer  string         `json:"manufacturer"`
	Model         string         `json:"model"`
	Serial        HardwareSerial `json:"serial"`
	BoardSerial   HardwareSerial `json:"board_serial"`
	ChassisSerial HardwareSerial `json:"chassis_serial"`
}
type HardwarePart struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	Manufacturer string         `json:"manufacturer"`
	Model        string         `json:"model"`
	PartNumber   string         `json:"part_number"`
	Serial       HardwareSerial `json:"serial"`
}
type HardwareIdentityV1 struct {
	SchemaVersion string         `json:"schema_version"`
	System        HardwareSystem `json:"system"`
	Components    []HardwarePart `json:"components"`
	// Absence in an incomplete enumeration cannot establish removal.
	IncompleteTypes []string `json:"incomplete_types"`
}

var errHardwareIdentity = errors.New("invalid hardware identity")
var identityPartID = regexp.MustCompile(`^(memory|storage|battery):[A-Za-z0-9._-]+$`)

func validIdentityText(s string) bool {
	return len(s) <= 128 && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func NewHardwareSerial(raw string) HardwareSerial {
	v := strings.TrimSpace(raw)
	if v == "" {
		return HardwareSerial{Reason: "not_reported"}
	}
	if !validIdentityText(v) {
		return HardwareSerial{Reason: "not_collected"}
	}
	key := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, v)
	switch key {
	case "tobefilledbyoem", "defaultstring", "none", "unknown", "na", "notapplicable", "notspecified", "systemserialnumber", "serialnumber", "oem", "null", "notavailable", "invalid", "noserialnumber":
		return HardwareSerial{Reason: "placeholder"}
	}
	if strings.Trim(key, "0") == "" {
		return HardwareSerial{Reason: "placeholder"}
	}
	return HardwareSerial{Value: &v}
}

func (s HardwareSerial) valid() bool {
	if s.Value == nil {
		return s.Reason == "not_reported" || s.Reason == "not_collected" || s.Reason == "placeholder"
	}
	return s.Reason == "" && validIdentityText(*s.Value) && NewHardwareSerial(*s.Value).Value != nil
}

func (h HardwareIdentityV1) Validate() error {
	s := h.System
	if h.SchemaVersion != HardwareIdentityV1Version || !validIdentityText(s.Manufacturer) || !validIdentityText(s.Model) || !s.Serial.valid() || !s.BoardSerial.valid() || !s.ChassisSerial.valid() || h.Components == nil || len(h.Components) > MaxIdentityComponents || h.IncompleteTypes == nil || len(h.IncompleteTypes) > 3 {
		return errHardwareIdentity
	}
	for i, k := range h.IncompleteTypes {
		if (k != "storage" && k != "battery" && k != "memory") || slices.Contains(h.IncompleteTypes[:i], k) {
			return errHardwareIdentity
		}
	}
	seen := map[string]bool{}
	for _, p := range h.Components {
		if len(p.ID) > 128 || !identityPartID.MatchString(p.ID) || !strings.HasPrefix(p.ID, p.Type+":") || seen[p.ID] || !validIdentityText(p.Manufacturer) || !validIdentityText(p.Model) || !validIdentityText(p.PartNumber) || !p.Serial.valid() {
			return errHardwareIdentity
		}
		seen[p.ID] = true
	}
	return nil
}

func (h HardwareIdentityV1) Canonical() ([]byte, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	h.Components = slices.Clone(h.Components)
	h.IncompleteTypes = slices.Clone(h.IncompleteTypes)
	slices.SortFunc(h.Components, func(a, b HardwarePart) int { return cmp.Compare(a.ID, b.ID) })
	slices.Sort(h.IncompleteTypes)
	data, err := json.Marshal(h)
	if err != nil || len(data) > MaxHardwareIdentityBytes {
		return nil, errHardwareIdentity
	}
	return data, nil
}

func DecodeHardwareIdentityV1(data []byte) (HardwareIdentityV1, error) {
	var h HardwareIdentityV1
	if len(data) > MaxHardwareIdentityBytes || !utf8.Valid(data) || json.Unmarshal(data, &h) != nil {
		return HardwareIdentityV1{}, errHardwareIdentity
	}
	return h, nil
}

func (h *HardwareIdentityV1) UnmarshalJSON(data []byte) error {
	type wire HardwareIdentityV1
	var v wire
	if len(data) > MaxHardwareIdentityBytes || !utf8.Valid(data) || decodeEnvelopeJSON(data, &v, []string{"schema_version", "system", "components", "incomplete_types"}) != nil {
		return errHardwareIdentity
	}
	*h = HardwareIdentityV1(v)
	return h.Validate()
}
func (s *HardwareSerial) UnmarshalJSON(data []byte) error {
	type wire HardwareSerial
	if decodeEnvelopeJSON(data, (*wire)(s), []string{"value", "reason"}, "value") != nil || !s.valid() {
		return errHardwareIdentity
	}
	return nil
}
func (s *HardwareSystem) UnmarshalJSON(data []byte) error {
	type wire HardwareSystem
	if decodeEnvelopeJSON(data, (*wire)(s), []string{"manufacturer", "model", "serial", "board_serial", "chassis_serial"}) != nil {
		return errHardwareIdentity
	}
	return nil
}
func (p *HardwarePart) UnmarshalJSON(data []byte) error {
	type wire HardwarePart
	if decodeEnvelopeJSON(data, (*wire)(p), []string{"id", "type", "manufacturer", "model", "part_number", "serial"}) != nil {
		return errHardwareIdentity
	}
	return nil
}
