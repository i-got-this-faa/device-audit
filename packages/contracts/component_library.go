package contracts

import (
	"crypto/sha256"
	"fmt"
	"maps"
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

var componentMakerAliases = map[string]string{
	"hewlett packard": "hp", "hewlett-packard": "hp", "hp inc": "hp",
	"asustek": "asus", "micro star": "msi",
}

// ComponentMakerAliases supplies the same aliases for grouping catalog rows in SQL.
func ComponentMakerAliases() map[string]string { return maps.Clone(componentMakerAliases) }

func ComponentMaker(raw string) string {
	maker, _ := NormalizeHardwareLabel(raw)
	if canonical, ok := componentMakerAliases[maker]; ok {
		return canonical
	}
	if maker == "unknown" {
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
	Removed      int    `json:"removed"`
	Current      int    `json:"current"`
	Previous     int    `json:"previous"`
}

type ComponentDevice struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Installed    bool   `json:"installed"`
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
