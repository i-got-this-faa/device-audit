package webconsole

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

const (
	FleetScopeEnterprise = "enterprise"
	FleetScopeGroup      = "group"
	FleetScopeSegment    = "network_segment"
	FleetScopeDevice     = "device"

	FleetDevicesSchemaV1     = "device-audit.fleet-devices.v1"
	FleetDiagnosticsSchemaV1 = "device-audit.fleet-diagnostics.v1"

	DefaultFleetPageLimit  = 20
	MaxFleetPageLimit      = 100
	DefaultFleetWindowDays = 14
	MaxFleetWindowDays     = 90
)

var (
	ErrFleetQueryInvalid   = errors.New("invalid fleet hierarchy query")
	ErrFleetScopeDenied    = errors.New("fleet scope access denied")
	ErrFleetDeviceNotFound = errors.New("enrolled device not found")
)

// IsFleetPath reports whether target names the console fleet hierarchy page.
func IsFleetPath(target string) bool {
	return target == "/console/fleet"
}

// FleetDevicesQuery scopes paginated fleet inventory and metadata reads.
type FleetDevicesQuery struct {
	DeploymentID     string
	Scope            string
	GroupID          string
	NetworkSegmentID string
	DeviceID         string
	ComponentType    string
	After            string
	Limit            int
}

// FleetDiagnosticsQuery scopes paginated fleet diagnostic history reads.
type FleetDiagnosticsQuery struct {
	DeploymentID     string
	Scope            string
	GroupID          string
	NetworkSegmentID string
	DeviceID         string
	After            string
	Limit            int
}

// FleetFilterOptions lists durable filter values present in the deployment.
type FleetFilterOptions struct {
	Groups          []string `json:"groups"`
	NetworkSegments []string `json:"network_segments"`
	ComponentTypes  []string `json:"component_types"`
}

// FleetMetadataSummary accounts for missing inventory, group, segment, and
// component model metadata across the active hierarchy scope.
type FleetMetadataSummary struct {
	EnrolledDevicesInScope       int `json:"enrolled_devices_in_scope"`
	InventoriedDevicesInScope    int `json:"inventoried_devices_in_scope"`
	MissingInventoryDevices      int `json:"missing_inventory_devices"`
	MissingGroupDevices          int `json:"missing_group_devices"`
	MissingNetworkSegmentDevices int `json:"missing_network_segment_devices"`
	ComponentsWithoutModelCount  int `json:"components_without_model_count"`
}

// FleetDeviceSummary represents one enrolled device in a hierarchy query.
type FleetDeviceSummary struct {
	DeviceID string `json:"device_id"`
	// Name is the device's memorable name, omitted for a device without one.
	Name                   string                  `json:"name,omitempty"`
	SigningKeyID           string                  `json:"signing_key_id"`
	EnrolledAt             string                  `json:"enrolled_at"`
	RevokedAt              string                  `json:"revoked_at,omitempty"`
	HasSample              bool                    `json:"has_sample"`
	LastObservedAt         string                  `json:"last_observed_at,omitempty"`
	FixtureSource          bool                    `json:"fixture_source"`
	HasInventory           bool                    `json:"has_inventory"`
	InventoryRevision      uint64                  `json:"inventory_revision,omitempty"`
	InventoryObservedAt    string                  `json:"inventory_observed_at,omitempty"`
	GroupID                string                  `json:"group_id,omitempty"`
	NetworkSegmentID       string                  `json:"network_segment_id,omitempty"`
	Components             []InventoryComponentRow `json:"components"`
	MissingModelCount      int                     `json:"missing_model_count"`
	DiagnosticCount        int                     `json:"diagnostic_count"`
	LatestDiagnosticAt     string                  `json:"latest_diagnostic_at,omitempty"`
	LatestDiagnosticStatus string                  `json:"latest_diagnostic_status,omitempty"`
}

// FleetDevicesResponse is the authenticated JSON contract for GET /console/api/fleet/devices.
type FleetDevicesResponse struct {
	SchemaVersion    string               `json:"schema_version"`
	DeploymentID     string               `json:"deployment_id"`
	Scope            string               `json:"scope"`
	GroupID          string               `json:"group_id,omitempty"`
	NetworkSegmentID string               `json:"network_segment_id,omitempty"`
	DeviceID         string               `json:"device_id,omitempty"`
	ComponentType    string               `json:"component_type,omitempty"`
	EmptyGroup       bool                 `json:"empty_group"`
	TotalMatching    int                  `json:"total_matching"`
	Limit            int                  `json:"limit"`
	NextAfter        *string              `json:"next_after"`
	Metadata         FleetMetadataSummary `json:"metadata"`
	Filters          FleetFilterOptions   `json:"filters"`
	Devices          []FleetDeviceSummary `json:"devices"`
}

// FleetDiagnosticEvidenceRef identifies one deduplicated evidence item on a diagnostic.
type FleetDiagnosticEvidenceRef struct {
	ReferenceID string `json:"reference_id"`
	SHA256      string `json:"sha256"`
	SizeBytes   int64  `json:"size_bytes"`
}

// FleetDiagnosticEntry summarizes one durable diagnostic assignment across the fleet.
type FleetDiagnosticEntry struct {
	AssignmentID string `json:"assignment_id"`
	DeviceID     string `json:"device_id"`
	// DeviceName is the device's memorable name, omitted when it has none.
	DeviceName               string                       `json:"device_name,omitempty"`
	GroupID                  string                       `json:"group_id,omitempty"`
	NetworkSegmentID         string                       `json:"network_segment_id,omitempty"`
	ProbeID                  string                       `json:"probe_id"`
	ComponentID              string                       `json:"component_id,omitempty"`
	Status                   string                       `json:"status"`
	ResultState              string                       `json:"result_state,omitempty"`
	ResultReason             string                       `json:"result_reason,omitempty"`
	IssuedAt                 string                       `json:"issued_at"`
	TerminalAt               string                       `json:"terminal_at,omitempty"`
	RawEvidenceCount         int                          `json:"raw_evidence_count"`
	DeduplicatedEvidence     int                          `json:"deduplicated_evidence_count"`
	DuplicateEvidenceRemoved int                          `json:"duplicate_evidence_removed"`
	Evidence                 []FleetDiagnosticEvidenceRef `json:"evidence,omitempty"`
	ManifestID               string                       `json:"manifest_id,omitempty"`
}

// FleetDiagnosticsResponse is the authenticated JSON contract for GET /console/api/fleet/diagnostics.
type FleetDiagnosticsResponse struct {
	SchemaVersion             string                 `json:"schema_version"`
	DeploymentID              string                 `json:"deployment_id"`
	Scope                     string                 `json:"scope"`
	GroupID                   string                 `json:"group_id,omitempty"`
	NetworkSegmentID          string                 `json:"network_segment_id,omitempty"`
	DeviceID                  string                 `json:"device_id,omitempty"`
	EmptyScope                bool                   `json:"empty_scope"`
	TotalAssignments          int                    `json:"total_assignments"`
	Limit                     int                    `json:"limit"`
	NextAfter                 *string                `json:"next_after"`
	RawEvidenceCount          int                    `json:"raw_evidence_count"`
	DeduplicatedEvidenceCount int                    `json:"deduplicated_evidence_count"`
	DuplicateEvidenceRemoved  int                    `json:"duplicate_evidence_removed"`
	Diagnostics               []FleetDiagnosticEntry `json:"diagnostics"`
}

// DeviceNameReader looks up current memorable device names for a set of device
// IDs. Missing names are omitted from the returned map.
type DeviceNameReader interface {
	DeviceNames(ctx context.Context, deviceIDs []string) (map[string]string, error)
}

// FleetConsole supplies authenticated fleet hierarchy, diagnostic history, and cohort data.
type FleetConsole interface {
	FleetDevices(ctx context.Context, query FleetDevicesQuery) (FleetDevicesResponse, error)
	FleetDiagnostics(ctx context.Context, query FleetDiagnosticsQuery) (FleetDiagnosticsResponse, error)
	FleetCohortTrends(ctx context.Context, req contracts.ComponentCohortsRequestV1) (contracts.ComponentCohortsV1, contracts.ComponentBatchRecommendationsV1, error)
}

// FleetDeviceViewRow renders one device inside the fleet hierarchy table/list.
type FleetDeviceViewRow struct {
	DeviceID               string
	Name                   string
	SigningKeyID           string
	EnrolledAt             string
	RevokedAt              string
	HasSample              bool
	LastObservedAt         string
	FixtureSource          bool
	HasInventory           bool
	InventoryRevision      uint64
	InventoryObservedAt    string
	GroupID                string
	NetworkSegmentID       string
	Components             []InventoryComponentRow
	MissingModelCount      int
	DiagnosticCount        int
	LatestDiagnosticAt     string
	LatestDiagnosticStatus string
	DeviceURL              string
	DiagnosticsURL         string
	LifecycleURL           string
	FleetDeviceURL         string
	FleetGroupURL          string
	FleetSegmentURL        string
}

// FleetDiagnosticViewRow renders one diagnostic history item on the fleet page.
type FleetDiagnosticViewRow struct {
	AssignmentID             string
	DeviceID                 string
	DeviceName               string
	GroupID                  string
	NetworkSegmentID         string
	ProbeID                  string
	ProbeLabel               string
	ComponentID              string
	Status                   string
	StatusLabel              string
	ResultState              string
	ResultReason             string
	IssuedAt                 string
	TerminalAt               string
	RawEvidenceCount         int
	DeduplicatedEvidence     int
	DuplicateEvidenceRemoved int
	Evidence                 []FleetDiagnosticEvidenceRef
	ManifestID               string
	ManifestURL              string
	DeviceURL                string
	DiagnosticsURL           string
	LifecycleURL             string
}

// FleetCohortEvidenceRow links a deduplicated cohort observation to device routes and manifests.
type FleetCohortEvidenceRow struct {
	EvidenceID           string
	DeviceID             string
	DeviceName           string
	ComponentID          string
	Window               string
	ObservedAt           string
	SourceKind           string
	SourceReference      string
	EvidenceSHA256       string
	DuplicateReportCount int
	AssignmentID         string
	ManifestID           string
	DeviceURL            string
	DiagnosticsURL       string
	LifecycleURL         string
	ManifestURL          string
}

// FleetCohortViewRow summarizes one component cohort trend.
type FleetCohortViewRow struct {
	CohortID                        string
	GroupBy                         string
	GroupID                         string
	NetworkSegmentID                string
	ComponentType                   string
	ComponentModel                  string
	Status                          string
	Classification                  string
	InventoriedDevices              int
	ComponentInstances              int
	CurrentAffectedDevices          int
	CurrentDeduplicatedFailures     int
	CurrentDuplicateReportsRemoved  int
	CurrentFailureRateText          string
	BaselineInventoriedDevices      string
	BaselineAffectedDevices         string
	BaselineDeduplicatedFailures    string
	BaselineDuplicateReportsRemoved string
	BaselineFailureRateText         string
	ChangePercentagePointsText      string
	Reasons                         []string
	Evidence                        []FleetCohortEvidenceRow
}

// FleetBatchRecViewRow summarizes one cohort batch recommendation.
type FleetBatchRecViewRow struct {
	BatchID                 string
	CohortID                string
	ComponentType           string
	ComponentModel          string
	GroupID                 string
	NetworkSegmentID        string
	Status                  string
	Action                  string
	AffectedDeviceCount     int
	CurrentFailureRateText  string
	BaselineFailureRateText string
	ChangePointsText        string
	CurrentFailureDays      int
	BaselineFailureDays     int
	CurrentCoverageText     string
	BaselineCoverageText    string
	Rationale               []string
	Uncertainty             []string
	EvidenceCount           int
}

// FleetView is the HTML view model for /console/fleet.
type FleetView struct {
	State            string
	CanAdmin         bool
	Scope            string
	GroupID          string
	NetworkSegmentID string
	DeviceID         string
	DeviceName       string
	ComponentType    string
	GroupBy          string
	WindowDays       int
	Limit            int
	After            string
	DiagAfter        string

	WindowStart   string
	WindowEnd     string
	BaselineStart string
	BaselineEnd   string

	Filters      FleetFilterOptions
	ScopeLinks   []ScenarioLink
	GroupLinks   []ScenarioLink
	SegmentLinks []ScenarioLink

	EmptyGroup     bool
	TotalMatching  int
	Metadata       FleetMetadataSummary
	Devices        []FleetDeviceViewRow
	FirstPageURL   string
	NextDevicesURL string
	PagedDevices   bool

	TotalDiagnostics          int
	DiagRawEvidenceCount      int
	DiagDedupEvidenceCount    int
	DiagDuplicateRemovedCount int
	Diagnostics               []FleetDiagnosticViewRow
	NextDiagnosticsURL        string
	PagedDiagnostics          bool

	CohortsDenied        bool
	CohortsNotice        string
	CohortStatus         string
	CohortDenominators   contracts.ComponentCohortDenominatorsV1
	CohortReasons        []string
	Cohorts              []FleetCohortViewRow
	BatchStatus          string
	BatchPolicyVersion   string
	BatchReasons         []string
	BatchRecommendations []FleetBatchRecViewRow
}

// Fleet builds the hierarchy, component trend, batch recommendation, and
// diagnostic history view for /console/fleet.
func Fleet(ctx context.Context, store FleetConsole, query url.Values, admin bool, now time.Time) (*FleetView, int, error) {
	now = now.UTC().Truncate(time.Second)
	view := &FleetView{
		CanAdmin:   admin,
		Scope:      FleetScopeEnterprise,
		WindowDays: DefaultFleetWindowDays,
		Limit:      DefaultFleetPageLimit,
	}

	var requestedDeploymentID string
	for key, values := range query {
		if len(values) != 1 {
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
		v := values[0]
		switch key {
		case "deployment_id":
			if !deviceIDPattern.MatchString(v) {
				view.State = "invalid"
				return view, http.StatusBadRequest, nil
			}
			requestedDeploymentID = v
		case "scope":
			view.Scope = v
		case "group_id":
			if v != "" && !deviceIDPattern.MatchString(v) {
				view.State = "invalid"
				return view, http.StatusBadRequest, nil
			}
			view.GroupID = v
		case "network_segment_id":
			if v != "" && !deviceIDPattern.MatchString(v) {
				view.State = "invalid"
				return view, http.StatusBadRequest, nil
			}
			view.NetworkSegmentID = v
		case "device_id":
			if v != "" && !deviceIDPattern.MatchString(v) {
				view.State = "invalid"
				return view, http.StatusBadRequest, nil
			}
			view.DeviceID = v
		case "component_type":
			if v != "" && !deviceIDPattern.MatchString(v) {
				view.State = "invalid"
				return view, http.StatusBadRequest, nil
			}
			view.ComponentType = v
		case "group_by":
			view.GroupBy = v
		case "window_days":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > MaxFleetWindowDays {
				view.State = "invalid"
				return view, http.StatusBadRequest, nil
			}
			view.WindowDays = n
		case "limit":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > MaxFleetPageLimit {
				view.State = "invalid"
				return view, http.StatusBadRequest, nil
			}
			view.Limit = n
		case "after":
			if v != "" && !deviceIDPattern.MatchString(v) {
				view.State = "invalid"
				return view, http.StatusBadRequest, nil
			}
			view.After = v
		case "diag_after":
			view.DiagAfter = v
		default:
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
	}

	switch view.Scope {
	case FleetScopeEnterprise:
	case FleetScopeGroup:
		if view.GroupID == "" {
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
	case FleetScopeSegment:
		if view.NetworkSegmentID == "" {
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
	case FleetScopeDevice:
		if view.DeviceID == "" {
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
	default:
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	}

	if view.GroupBy == "" {
		switch view.Scope {
		case FleetScopeGroup:
			view.GroupBy = contracts.ComponentCohortGroupByGroupAndComponent
		case FleetScopeSegment:
			view.GroupBy = contracts.ComponentCohortGroupBySegmentAndComponent
		default:
			view.GroupBy = contracts.ComponentCohortGroupByComponent
		}
	}
	switch view.GroupBy {
	case contracts.ComponentCohortGroupByComponent,
		contracts.ComponentCohortGroupByGroupAndComponent,
		contracts.ComponentCohortGroupBySegmentAndComponent:
	default:
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	}

	windowEnd := now
	windowStart := windowEnd.AddDate(0, 0, -view.WindowDays)
	baselineEnd := windowStart
	baselineStart := baselineEnd.AddDate(0, 0, -view.WindowDays)
	view.WindowStart = utc(windowStart)
	view.WindowEnd = utc(windowEnd)
	view.BaselineStart = utc(baselineStart)
	view.BaselineEnd = utc(baselineEnd)

	view.ScopeLinks = []ScenarioLink{
		{Label: "Enterprise", URL: fleetFilterURL(FleetScopeEnterprise, "", "", "", view.ComponentType, view.GroupBy, view.WindowDays, view.Limit), Selected: view.Scope == FleetScopeEnterprise},
	}

	if store == nil {
		view.State = "not-configured"
		return view, http.StatusOK, nil
	}

	devResp, err := store.FleetDevices(ctx, FleetDevicesQuery{
		DeploymentID:     requestedDeploymentID,
		Scope:            view.Scope,
		GroupID:          view.GroupID,
		NetworkSegmentID: view.NetworkSegmentID,
		DeviceID:         view.DeviceID,
		ComponentType:    view.ComponentType,
		After:            view.After,
		Limit:            view.Limit,
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrFleetScopeDenied):
			view.State = "denied"
			return view, http.StatusForbidden, nil
		case errors.Is(err, ErrFleetQueryInvalid):
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		case errors.Is(err, ErrFleetDeviceNotFound):
			view.State = "not-found"
			return view, http.StatusNotFound, nil
		default:
			view.State = "error"
			return view, http.StatusServiceUnavailable, err
		}
	}

	diagResp, err := store.FleetDiagnostics(ctx, FleetDiagnosticsQuery{
		DeploymentID:     requestedDeploymentID,
		Scope:            view.Scope,
		GroupID:          view.GroupID,
		NetworkSegmentID: view.NetworkSegmentID,
		DeviceID:         view.DeviceID,
		After:            view.DiagAfter,
		Limit:            view.Limit,
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrFleetScopeDenied):
			view.State = "denied"
			return view, http.StatusForbidden, nil
		case errors.Is(err, ErrFleetQueryInvalid):
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		case errors.Is(err, ErrFleetDeviceNotFound):
			view.State = "not-found"
			return view, http.StatusNotFound, nil
		default:
			view.State = "error"
			return view, http.StatusServiceUnavailable, err
		}
	}

	view.Filters = devResp.Filters
	view.EmptyGroup = devResp.EmptyGroup
	view.TotalMatching = devResp.TotalMatching
	view.Metadata = devResp.Metadata
	view.PagedDevices = view.After != ""
	view.FirstPageURL = fleetPageURL(view.Scope, view.GroupID, view.NetworkSegmentID, view.DeviceID, view.ComponentType, view.GroupBy, view.WindowDays, view.Limit, "", view.DiagAfter)
	for _, grp := range devResp.Filters.Groups {
		view.GroupLinks = append(view.GroupLinks, ScenarioLink{
			Label:    grp,
			URL:      fleetFilterURL(FleetScopeGroup, grp, "", "", view.ComponentType, contracts.ComponentCohortGroupByGroupAndComponent, view.WindowDays, view.Limit),
			Selected: view.Scope == FleetScopeGroup && view.GroupID == grp,
		})
	}
	for _, seg := range devResp.Filters.NetworkSegments {
		view.SegmentLinks = append(view.SegmentLinks, ScenarioLink{
			Label:    seg,
			URL:      fleetFilterURL(FleetScopeSegment, "", seg, "", view.ComponentType, contracts.ComponentCohortGroupBySegmentAndComponent, view.WindowDays, view.Limit),
			Selected: view.Scope == FleetScopeSegment && view.NetworkSegmentID == seg,
		})
	}

	for _, d := range devResp.Devices {
		devURL := "/console/devices/" + url.PathEscape(d.DeviceID)
		row := FleetDeviceViewRow{
			DeviceID:               d.DeviceID,
			Name:                   d.Name,
			SigningKeyID:           d.SigningKeyID,
			EnrolledAt:             d.EnrolledAt,
			RevokedAt:              d.RevokedAt,
			HasSample:              d.HasSample,
			LastObservedAt:         d.LastObservedAt,
			FixtureSource:          d.FixtureSource,
			HasInventory:           d.HasInventory,
			InventoryRevision:      d.InventoryRevision,
			InventoryObservedAt:    d.InventoryObservedAt,
			GroupID:                d.GroupID,
			NetworkSegmentID:       d.NetworkSegmentID,
			Components:             d.Components,
			MissingModelCount:      d.MissingModelCount,
			DiagnosticCount:        d.DiagnosticCount,
			LatestDiagnosticAt:     d.LatestDiagnosticAt,
			LatestDiagnosticStatus: d.LatestDiagnosticStatus,
			DeviceURL:              devURL,
			DiagnosticsURL:         devURL + "/diagnostics",
			LifecycleURL:           devURL + "/lifecycle",
			FleetDeviceURL:         fleetFilterURL(FleetScopeDevice, "", "", d.DeviceID, view.ComponentType, contracts.ComponentCohortGroupByComponent, view.WindowDays, view.Limit),
		}
		if d.GroupID != "" {
			row.FleetGroupURL = fleetFilterURL(FleetScopeGroup, d.GroupID, "", "", view.ComponentType, contracts.ComponentCohortGroupByGroupAndComponent, view.WindowDays, view.Limit)
		}
		if d.NetworkSegmentID != "" {
			row.FleetSegmentURL = fleetFilterURL(FleetScopeSegment, "", d.NetworkSegmentID, "", view.ComponentType, contracts.ComponentCohortGroupBySegmentAndComponent, view.WindowDays, view.Limit)
		}
		view.Devices = append(view.Devices, row)
	}
	if devResp.NextAfter != nil {
		view.NextDevicesURL = fleetPageURL(view.Scope, view.GroupID, view.NetworkSegmentID, view.DeviceID, view.ComponentType, view.GroupBy, view.WindowDays, view.Limit, *devResp.NextAfter, view.DiagAfter)
	}

	view.TotalDiagnostics = diagResp.TotalAssignments
	view.DiagRawEvidenceCount = diagResp.RawEvidenceCount
	view.DiagDedupEvidenceCount = diagResp.DeduplicatedEvidenceCount
	view.DiagDuplicateRemovedCount = diagResp.DuplicateEvidenceRemoved
	view.PagedDiagnostics = view.DiagAfter != ""
	for _, entry := range diagResp.Diagnostics {
		devURL := "/console/devices/" + url.PathEscape(entry.DeviceID)
		label := diagnosticStatusLabels[workflowsStatusFromString(entry.Status)]
		if label == "" {
			label = entry.Status
		}
		row := FleetDiagnosticViewRow{
			AssignmentID:             entry.AssignmentID,
			DeviceID:                 entry.DeviceID,
			DeviceName:               entry.DeviceName,
			GroupID:                  entry.GroupID,
			NetworkSegmentID:         entry.NetworkSegmentID,
			ProbeID:                  entry.ProbeID,
			ProbeLabel:               probeLabel(entry.ProbeID),
			ComponentID:              entry.ComponentID,
			Status:                   entry.Status,
			StatusLabel:              label,
			ResultState:              entry.ResultState,
			ResultReason:             entry.ResultReason,
			IssuedAt:                 entry.IssuedAt,
			TerminalAt:               entry.TerminalAt,
			RawEvidenceCount:         entry.RawEvidenceCount,
			DeduplicatedEvidence:     entry.DeduplicatedEvidence,
			DuplicateEvidenceRemoved: entry.DuplicateEvidenceRemoved,
			Evidence:                 entry.Evidence,
			ManifestID:               entry.ManifestID,
			DeviceURL:                devURL,
			DiagnosticsURL:           devURL + "/diagnostics",
			LifecycleURL:             devURL + "/lifecycle",
		}
		if entry.ManifestID != "" {
			row.ManifestURL = "/console/audit-manifests/" + url.PathEscape(entry.ManifestID)
		}
		view.Diagnostics = append(view.Diagnostics, row)
	}
	if diagResp.NextAfter != nil {
		view.NextDiagnosticsURL = fleetPageURL(view.Scope, view.GroupID, view.NetworkSegmentID, view.DeviceID, view.ComponentType, view.GroupBy, view.WindowDays, view.Limit, view.After, *diagResp.NextAfter)
	}

	if !admin {
		view.CohortsDenied = true
		view.CohortsNotice = "Administrator authentication is required to query component cohorts and batch recommendations."
		view.State = "ready"
		return view, http.StatusOK, nil
	}

	req := contracts.ComponentCohortsRequestV1{
		Schema:              contracts.ComponentCohortsRequestSchemaV1,
		BaselineWindowStart: &baselineStart,
		BaselineWindowEnd:   &baselineEnd,
		WindowStart:         windowStart,
		WindowEnd:           windowEnd,
		GroupBy:             view.GroupBy,
		GroupID:             view.GroupID,
		NetworkSegmentID:    view.NetworkSegmentID,
		ComponentType:       view.ComponentType,
	}
	if view.DeviceID != "" {
		req.DeviceIDs = []string{view.DeviceID}
	}
	cohorts, batch, err := store.FleetCohortTrends(ctx, req)
	if err != nil {
		switch {
		case errors.Is(err, ErrFleetScopeDenied):
			view.CohortsDenied = true
			view.CohortsNotice = "Cohort and batch trend scope is denied for the active session."
		default:
			view.State = "error"
			return view, http.StatusServiceUnavailable, err
		}
	} else {
		view.CohortStatus = cohorts.Status
		view.CohortDenominators = cohorts.Denominators
		view.CohortReasons = cohorts.Reasons
		view.Cohorts = projectFleetCohorts(cohorts.Cohorts)
		view.BatchStatus = batch.Status
		view.BatchPolicyVersion = batch.PolicyVersion
		view.BatchReasons = batch.Reasons
		view.BatchRecommendations = projectFleetBatchRecommendations(batch.Recommendations)
	}

	if view.DeviceID != "" {
		for _, d := range view.Devices {
			if d.DeviceID == view.DeviceID && d.Name != "" {
				view.DeviceName = d.Name
				break
			}
		}
	}
	if reader, ok := store.(DeviceNameReader); ok {
		var ids []string
		if view.DeviceID != "" && view.DeviceName == "" {
			ids = append(ids, view.DeviceID)
		}
		for _, c := range view.Cohorts {
			for _, ev := range c.Evidence {
				if ev.DeviceID != "" {
					ids = append(ids, ev.DeviceID)
				}
			}
		}
		if len(ids) > 0 {
			if names, err := reader.DeviceNames(ctx, ids); err == nil {
				if view.DeviceID != "" && view.DeviceName == "" {
					view.DeviceName = names[view.DeviceID]
				}
				for i := range view.Cohorts {
					for j := range view.Cohorts[i].Evidence {
						ev := &view.Cohorts[i].Evidence[j]
						ev.DeviceName = names[ev.DeviceID]
					}
				}
			}
		}
	}

	view.State = "ready"
	return view, http.StatusOK, nil
}

func workflowsStatusFromString(s string) workflows.AssignmentStatus {
	return workflows.AssignmentStatus(s)
}

func projectFleetCohorts(cohorts []contracts.ComponentCohortV1) []FleetCohortViewRow {
	out := make([]FleetCohortViewRow, 0, len(cohorts))
	for _, c := range cohorts {
		row := FleetCohortViewRow{
			CohortID:                        c.CohortID,
			GroupBy:                         c.GroupBy,
			GroupID:                         c.GroupID,
			NetworkSegmentID:                c.NetworkSegmentID,
			ComponentType:                   c.ComponentType,
			ComponentModel:                  c.ComponentModel,
			Status:                          c.Status,
			Classification:                  c.Classification,
			InventoriedDevices:              c.InventoriedDevices,
			ComponentInstances:              c.ComponentInstances,
			CurrentAffectedDevices:          c.CurrentAffectedDevices,
			CurrentDeduplicatedFailures:     c.CurrentDeduplicatedFailures,
			CurrentDuplicateReportsRemoved:  c.CurrentDuplicateReportsRemoved,
			CurrentFailureRateText:          formatPercentPtr(c.CurrentFailureRatePercent),
			BaselineInventoriedDevices:      formatIntPtr(c.BaselineInventoriedDevices),
			BaselineAffectedDevices:         formatIntPtr(c.BaselineAffectedDevices),
			BaselineDeduplicatedFailures:    formatIntPtr(c.BaselineDeduplicatedFailures),
			BaselineDuplicateReportsRemoved: formatIntPtr(c.BaselineDuplicateReportsRemoved),
			BaselineFailureRateText:         formatPercentPtr(c.BaselineFailureRatePercent),
			ChangePercentagePointsText:      formatDeltaPtr(c.ChangePercentagePoints),
			Reasons:                         c.Reasons,
		}
		for _, ev := range c.Evidence {
			devURL := "/console/devices/" + url.PathEscape(ev.DeviceID)
			evRow := FleetCohortEvidenceRow{
				EvidenceID:           ev.EvidenceID,
				DeviceID:             ev.DeviceID,
				ComponentID:          ev.ComponentID,
				Window:               ev.Window,
				ObservedAt:           utc(ev.ObservedAt),
				SourceKind:           ev.SourceKind,
				SourceReference:      ev.SourceReference,
				EvidenceSHA256:       ev.EvidenceSHA256,
				DuplicateReportCount: ev.DuplicateReportCount,
				AssignmentID:         ev.AssignmentID,
				ManifestID:           ev.ManifestID,
				DeviceURL:            devURL,
				DiagnosticsURL:       devURL + "/diagnostics",
				LifecycleURL:         devURL + "/lifecycle",
			}
			if ev.ManifestID != "" {
				evRow.ManifestURL = "/console/audit-manifests/" + url.PathEscape(ev.ManifestID)
			}
			row.Evidence = append(row.Evidence, evRow)
		}
		out = append(out, row)
	}
	return out
}

func projectFleetBatchRecommendations(recs []contracts.ComponentBatchRecommendationV1) []FleetBatchRecViewRow {
	out := make([]FleetBatchRecViewRow, 0, len(recs))
	for _, r := range recs {
		curCov := fmt.Sprintf("%d/%d devices >= minimum sampled days (range %d-%d of %dd)",
			r.CurrentSamplingCoverage.Devices-r.CurrentSamplingCoverage.InsufficientlySampledDevices,
			r.CurrentSamplingCoverage.Devices,
			r.CurrentSamplingCoverage.MinimumSampledDaysPerDevice,
			r.CurrentSamplingCoverage.MaximumSampledDaysPerDevice,
			r.CurrentSamplingCoverage.WindowDays,
		)
		baseCov := "None"
		if r.BaselineSamplingCoverage != nil {
			baseCov = fmt.Sprintf("%d/%d devices >= minimum sampled days (range %d-%d of %dd)",
				r.BaselineSamplingCoverage.Devices-r.BaselineSamplingCoverage.InsufficientlySampledDevices,
				r.BaselineSamplingCoverage.Devices,
				r.BaselineSamplingCoverage.MinimumSampledDaysPerDevice,
				r.BaselineSamplingCoverage.MaximumSampledDaysPerDevice,
				r.BaselineSamplingCoverage.WindowDays,
			)
		}
		out = append(out, FleetBatchRecViewRow{
			BatchID:                 r.BatchID,
			CohortID:                r.CohortID,
			ComponentType:           r.ComponentType,
			ComponentModel:          r.ComponentModel,
			GroupID:                 r.GroupID,
			NetworkSegmentID:        r.NetworkSegmentID,
			Status:                  r.Status,
			Action:                  r.Action,
			AffectedDeviceCount:     r.AffectedDeviceCount,
			CurrentFailureRateText:  formatPercentPtr(r.CurrentFailureRatePercent),
			BaselineFailureRateText: formatPercentPtr(r.BaselineFailureRatePercent),
			ChangePointsText:        formatDeltaPtr(r.ChangePercentagePoints),
			CurrentFailureDays:      r.CurrentFailureDays,
			BaselineFailureDays:     r.BaselineFailureDays,
			CurrentCoverageText:     curCov,
			BaselineCoverageText:    baseCov,
			Rationale:               r.Rationale,
			Uncertainty:             r.Uncertainty,
			EvidenceCount:           len(r.Evidence),
		})
	}
	return out
}

func formatPercentPtr(v *float64) string {
	if v == nil {
		return "Insufficient evidence"
	}
	return strconv.FormatFloat(*v, 'f', 2, 64) + "%"
}

func formatDeltaPtr(v *float64) string {
	if v == nil {
		return "Insufficient evidence"
	}
	sign := ""
	if *v > 0 {
		sign = "+"
	}
	return sign + strconv.FormatFloat(*v, 'f', 2, 64) + " pp"
}

func formatIntPtr(v *int) string {
	if v == nil {
		return "None"
	}
	return strconv.Itoa(*v)
}

func fleetFilterURL(scope, groupID, segmentID, deviceID, componentType, groupBy string, windowDays, limit int) string {
	return fleetPageURL(scope, groupID, segmentID, deviceID, componentType, groupBy, windowDays, limit, "", "")
}

func fleetPageURL(scope, groupID, segmentID, deviceID, componentType, groupBy string, windowDays, limit int, after, diagAfter string) string {
	v := url.Values{}
	if scope != "" {
		v.Set("scope", scope)
	}
	if groupID != "" {
		v.Set("group_id", groupID)
	}
	if segmentID != "" {
		v.Set("network_segment_id", segmentID)
	}
	if deviceID != "" {
		v.Set("device_id", deviceID)
	}
	if componentType != "" {
		v.Set("component_type", componentType)
	}
	if groupBy != "" {
		v.Set("group_by", groupBy)
	}
	if windowDays > 0 {
		v.Set("window_days", strconv.Itoa(windowDays))
	}
	if limit > 0 {
		v.Set("limit", strconv.Itoa(limit))
	}
	if after != "" {
		v.Set("after", after)
	}
	if diagAfter != "" {
		v.Set("diag_after", diagAfter)
	}
	return "/console/fleet?" + v.Encode()
}

// ValidateFleetScope checks shared query invariants for controller APIs and HTML views.
func ValidateFleetScope(scope, groupID, segmentID, deviceID string) error {
	switch scope {
	case "", FleetScopeEnterprise:
		return nil
	case FleetScopeGroup:
		if !deviceIDPattern.MatchString(groupID) {
			return fmt.Errorf("%w: group scope requires group_id", ErrFleetQueryInvalid)
		}
		return nil
	case FleetScopeSegment:
		if !deviceIDPattern.MatchString(segmentID) {
			return fmt.Errorf("%w: network_segment scope requires network_segment_id", ErrFleetQueryInvalid)
		}
		return nil
	case FleetScopeDevice:
		if !deviceIDPattern.MatchString(deviceID) {
			return fmt.Errorf("%w: device scope requires device_id", ErrFleetQueryInvalid)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported scope %q", ErrFleetQueryInvalid, scope)
	}
}

// SanitizeCohortGroupBy checks supported component cohort group_by values.
func SanitizeCohortGroupBy(v string) bool {
	switch strings.TrimSpace(v) {
	case contracts.ComponentCohortGroupByComponent,
		contracts.ComponentCohortGroupByGroupAndComponent,
		contracts.ComponentCohortGroupBySegmentAndComponent:
		return true
	default:
		return false
	}
}
