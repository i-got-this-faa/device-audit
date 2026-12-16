package contracts

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const (
	MinHardwareYear = 1950
	MaxHardwareYear = 2100
)

var (
	hardwareLabelPattern = regexp.MustCompile(`^[a-z0-9]+([ -][a-z0-9]+)*$`)
	hardwareDigitRun     = regexp.MustCompile(`[0-9]{7}`)
	hardwareIdentifier   = regexp.MustCompile(`(^|[ -])([a-f0-9]{8,}|(desktop|laptop|workstation|host|pc|win)-[a-z0-9]+|serial([ -]?number)?|uuid|hostname|asset([ -]?tag)?|service[ -]tag|s[ -]n[a-z0-9]*|sn([a-z0-9]*[0-9][a-z0-9]*)?|undefined[0-9]*|unspecified)([ -]|$)`)
	hardwarePhone        = regexp.MustCompile(`(^|[ -])[0-9]{3}[ -][0-9]{3}[ -][0-9]{4}([ -]|$)`)
	hardwareMAC          = regexp.MustCompile(`(^|[ -])([a-f0-9]{2}[ -]){5}[a-f0-9]{2}([ -]|$)`)
	hardwareSSN          = regexp.MustCompile(`(^|[ -])[0-9]{3}[ -][0-9]{2}[ -][0-9]{4}([ -]|$)`)
	hardwareLongToken    = regexp.MustCompile(`[a-z0-9]{16}`)
	hardwareLetter       = regexp.MustCompile(`[a-z]`)
)

// NormalizeHardwareLabel canonicalizes a known catalog maker/model. Callers
// must source labels from catalog fields. Lexical checks cannot identify every
// personal name or distinguish every short serial from a product code.
func NormalizeHardwareLabel(label string) (string, error) {
	for _, r := range label {
		if r > 127 || (r < 32 && r != '\t') {
			return "", fmt.Errorf("invalid hardware catalog label")
		}
	}
	canonical := strings.ToLower(strings.Join(strings.Fields(label), " "))
	if err := validateHardwareLabel(canonical); err != nil {
		return "", err
	}
	return canonical, nil
}

func validateHardwareLabel(label string) error {
	if len(label) > 80 || !hardwareLabelPattern.MatchString(label) || !hardwareLetter.MatchString(label) ||
		hardwareDigitRun.MatchString(label) || hardwareIdentifier.MatchString(label) ||
		hardwarePhone.MatchString(label) || hardwareSSN.MatchString(label) || hardwareMAC.MatchString(label) || hardwareLongToken.MatchString(label) {
		return fmt.Errorf("invalid hardware catalog label")
	}
	return nil
}

func validOptionalHardwareYear(year int) bool {
	return year == 0 || year >= MinHardwareYear && year <= MaxHardwareYear
}

func validHardwareClass(class string) bool {
	switch class {
	case "laptop", "desktop", "workstation", "server", "other", "unknown":
		return true
	}
	return false
}

func validateHardwareMetadata(manufacturer, model, class string, manufactureYear, acquisitionYear int) error {
	for _, label := range []string{manufacturer, model} {
		if label != "" {
			if err := validateHardwareLabel(label); err != nil {
				return err
			}
		}
	}
	if class != "" && !validHardwareClass(class) {
		return fmt.Errorf("invalid hardware class")
	}
	if !validOptionalHardwareYear(manufactureYear) || !validOptionalHardwareYear(acquisitionYear) ||
		(manufactureYear != 0 && acquisitionYear != 0 && acquisitionYear < manufactureYear) {
		return fmt.Errorf("invalid hardware years")
	}
	return nil
}

func validatePresentHardwareFields(fields map[string]json.RawMessage, labels, years []string) error {
	for _, name := range labels {
		if raw, ok := fields[name]; ok {
			var value string
			if json.Unmarshal(raw, &value) != nil || value == "" {
				return fmt.Errorf("%s must be a nonempty string when present", name)
			}
		}
	}
	for _, name := range years {
		if raw, ok := fields[name]; ok {
			var value int
			if json.Unmarshal(raw, &value) != nil || value == 0 {
				return fmt.Errorf("%s must be a year when present", name)
			}
		}
	}
	return nil
}
