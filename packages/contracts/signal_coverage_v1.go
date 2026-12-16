package contracts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const SignalCoverageV1Version = "device-audit.signal-coverage.v1"

// Signal groups evaluated when building a device health assessment.
const (
	SignalGroupHardwareWear        = "hardware_wear"
	SignalGroupOperationalPressure = "operational_pressure"
	SignalGroupFaultHistory        = "fault_history"
	SignalGroupModelForecast       = "model_forecast"
)

// Structured reasons explaining why an expected signal group was not evaluated.
const (
	SignalMissingNotReported        = "not_reported"
	SignalMissingSensorUnavailable  = "sensor_unavailable"
	SignalMissingBaselineBuilding   = "baseline_building"
	SignalMissingInsufficientSample = "insufficient_samples"
	SignalMissingModelUnavailable   = "model_unavailable"
	SignalMissingFeatureIncomplete  = "feature_vector_incomplete"
	SignalMissingStaleEvidence      = "stale_evidence"
	SignalMissingNotApplicable      = "not_applicable"
)

// SignalCoverageMissingGroupV1 names one expected signal group that was not
// evaluated and records why it is absent.
type SignalCoverageMissingGroupV1 struct {
	Group  string `json:"group"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
}

// SignalCoverageV1 records which signal groups were evaluated versus expected
// for a device assessment, along with an explicit reason for every missing
// group. Absence is never zero-filled or collapsed into a healthy claim.
type SignalCoverageV1 struct {
	SchemaVersion   string                         `json:"schema_version"`
	EvaluatedGroups []string                       `json:"evaluated_groups"`
	ExpectedGroups  []string                       `json:"expected_groups"`
	MissingGroups   []SignalCoverageMissingGroupV1 `json:"missing_groups"`
}

func (m *SignalCoverageMissingGroupV1) UnmarshalJSON(data []byte) error {
	if err := rejectEnvelopeDuplicateKeys(data); err != nil {
		return err
	}
	if err := requireJSONFieldNames(data, "group", "reason", "detail"); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, name := range []string{"group", "reason"} {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("missing or null field %s", name)
		}
	}
	if value, ok := fields["detail"]; ok {
		trimmed := bytes.TrimSpace(value)
		if bytes.Equal(trimmed, []byte("null")) {
			return fmt.Errorf("null field detail")
		}
		var detail string
		if err := json.Unmarshal(trimmed, &detail); err != nil {
			return fmt.Errorf("invalid field detail: %w", err)
		}
		if detail == "" {
			return fmt.Errorf("empty field detail")
		}
	}
	type wire SignalCoverageMissingGroupV1
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*wire)(m))
}

func (c *SignalCoverageV1) UnmarshalJSON(data []byte) error {
	type wire SignalCoverageV1
	return decodeEnvelopeJSON(data, (*wire)(c), []string{"schema_version", "evaluated_groups", "expected_groups", "missing_groups"})
}

func validSignalGroup(group string) bool {
	switch group {
	case SignalGroupHardwareWear, SignalGroupOperationalPressure, SignalGroupFaultHistory, SignalGroupModelForecast:
		return true
	}
	return false
}

func validSignalMissingReason(reason string) bool {
	switch reason {
	case SignalMissingNotReported,
		SignalMissingSensorUnavailable,
		SignalMissingBaselineBuilding,
		SignalMissingInsufficientSample,
		SignalMissingModelUnavailable,
		SignalMissingFeatureIncomplete,
		SignalMissingStaleEvidence,
		SignalMissingNotApplicable:
		return true
	}
	return false
}

func validCoverageDetail(detail string) bool {
	if detail == "" {
		return true
	}
	if strings.TrimSpace(detail) == "" || utf8.RuneCountInString(detail) > 160 {
		return false
	}
	for _, r := range detail {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Validate checks schema version, allowed group/reason identifiers, uniqueness,
// and that EvaluatedGroups and MissingGroups form an exact partition of
// ExpectedGroups.
func (c SignalCoverageV1) Validate() error {
	if c.SchemaVersion != SignalCoverageV1Version {
		return fmt.Errorf("unsupported signal coverage schema_version %q", c.SchemaVersion)
	}
	if c.EvaluatedGroups == nil || c.ExpectedGroups == nil || c.MissingGroups == nil {
		return fmt.Errorf("evaluated_groups, expected_groups, and missing_groups must be non-null arrays")
	}
	if len(c.ExpectedGroups) == 0 {
		return fmt.Errorf("expected_groups must contain at least one signal group")
	}
	expected := make(map[string]bool, len(c.ExpectedGroups))
	for _, g := range c.ExpectedGroups {
		if !validSignalGroup(g) {
			return fmt.Errorf("unsupported expected signal group %q", g)
		}
		if expected[g] {
			return fmt.Errorf("duplicate expected signal group %q", g)
		}
		expected[g] = true
	}
	evaluated := make(map[string]bool, len(c.EvaluatedGroups))
	for _, g := range c.EvaluatedGroups {
		if !validSignalGroup(g) {
			return fmt.Errorf("unsupported evaluated signal group %q", g)
		}
		if !expected[g] {
			return fmt.Errorf("evaluated signal group %q is not in expected_groups", g)
		}
		if evaluated[g] {
			return fmt.Errorf("duplicate evaluated signal group %q", g)
		}
		evaluated[g] = true
	}
	missing := make(map[string]bool, len(c.MissingGroups))
	for _, item := range c.MissingGroups {
		if !validSignalGroup(item.Group) {
			return fmt.Errorf("unsupported missing signal group %q", item.Group)
		}
		if !expected[item.Group] {
			return fmt.Errorf("missing signal group %q is not in expected_groups", item.Group)
		}
		if evaluated[item.Group] {
			return fmt.Errorf("signal group %q cannot be both evaluated and missing", item.Group)
		}
		if missing[item.Group] {
			return fmt.Errorf("duplicate missing signal group %q", item.Group)
		}
		if !validSignalMissingReason(item.Reason) {
			return fmt.Errorf("unsupported missing signal reason %q", item.Reason)
		}
		if !validCoverageDetail(item.Detail) {
			return fmt.Errorf("invalid detail for missing signal group %q", item.Group)
		}
		missing[item.Group] = true
	}
	if len(evaluated)+len(missing) != len(expected) {
		return fmt.Errorf("evaluated_groups and missing_groups must partition expected_groups")
	}
	return nil
}
