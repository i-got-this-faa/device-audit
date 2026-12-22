package contracts

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// ComponentKey keeps model fallbacks separate from searchable part numbers.
type ComponentKey struct {
	Type         string `json:"type"`
	Manufacturer string `json:"manufacturer"`
	PartNumber   string `json:"part_number"`
	Model        string `json:"model"`
}

func (k ComponentKey) ID() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join([]string{k.Type, k.Manufacturer, k.PartNumber, k.Model}, "\x00"))))
}

// ComponentMaker folds the system aliases also used by the SMBIOS collector.
func ComponentMaker(raw string) string {
	maker, _ := NormalizeHardwareLabel(raw)
	switch maker {
	case "hewlett packard", "hewlett-packard", "hp inc":
		return "hp"
	case "asustek":
		return "asus"
	case "micro star":
		return "msi"
	case "unknown":
		return ""
	}
	return maker
}

func LibraryKey(component ComponentV2) (ComponentKey, bool) {
	var key ComponentKey
	key.Type, _ = NormalizeHardwareLabel(component.Type)
	key.Manufacturer = ComponentMaker(component.Manufacturer)
	if component.PartNumber != "" {
		key.PartNumber, _ = NormalizePartNumber(component.PartNumber)
	} else {
		key.Model, _ = NormalizeHardwareLabel(component.Model)
	}
	return key, key.Type != "" && key.Manufacturer != "" && (key.PartNumber != "" || key.Model != "" && key.Model != "unknown")
}

type ComponentWindow struct {
	Observed     int      `json:"observed"`
	ObservedDays int      `json:"observed_device_days"`
	Affected     int      `json:"affected"`
	Rate         *float64 `json:"rate"`
}

type ComponentBreakdown struct {
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Devices      int    `json:"devices"`
	Current      int    `json:"current"`
	Previous     int    `json:"previous"`
}

type ComponentDevice struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Current      bool   `json:"current"`
	Previous     bool   `json:"previous"`
}

type ComponentEntry struct {
	ComponentKey
	ID           string               `json:"id"`
	Devices      int                  `json:"devices"`
	Breakdown    []ComponentBreakdown `json:"breakdown"`
	Current      ComponentWindow      `json:"current"`
	Previous     ComponentWindow      `json:"previous"`
	Trend        *float64             `json:"trend"`
	AcrossMakers bool                 `json:"fails_across_makers"`
	Members      []ComponentDevice    `json:"members,omitempty"`
}

type ComponentLibrary struct {
	Current  ReliabilityWindowV1 `json:"current"`
	Previous ReliabilityWindowV1 `json:"previous"`
	Pending  bool                `json:"pending"`
	Total    int                 `json:"total"`
	Entries  []ComponentEntry    `json:"entries"`
}
