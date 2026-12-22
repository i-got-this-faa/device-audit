package webconsole

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// ExportSchemaVersion identifies the on-demand report export document.
	ExportSchemaVersion = "console-report-export/v1"
	// MaxExportDevices bounds how many devices one fleet export may select.
	MaxExportDevices = 25
	// MaxExportManifests bounds manifests (and their reference detail) per export.
	MaxExportManifests = 50
	// MaxExportBytes bounds the serialized export. Larger results are refused,
	// never silently truncated.
	MaxExportBytes = 2 << 20
)

var (
	// ErrExportInvalid reports an unknown, repeated or malformed export query.
	ErrExportInvalid = errors.New("invalid export request")
	// ErrExportTooLarge reports an export whose serialized size exceeds MaxExportBytes.
	ErrExportTooLarge = errors.New("export exceeds the size limit; select fewer devices or lower the limit")

	exportFilenameUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]`)
)

// ExportScope records what the requester selected, so a reader can tell a
// filtered report from a deployment-wide one.
type ExportScope struct {
	DeviceIDs      []string `json:"device_ids,omitempty"`
	ManifestLimit  int      `json:"manifest_limit"`
	WindowDays     int      `json:"longevity_window_days,omitempty"`
	DeploymentWide bool     `json:"deployment_wide"`
}

// ExportMethodology names the policy, method and factor-set versions behind
// the figures so a report is interpretable without the browser.
type ExportMethodology struct {
	LifecyclePolicyVersion  string `json:"lifecycle_policy_version,omitempty"`
	SustainabilityMethod    string `json:"sustainability_methodology_version,omitempty"`
	FactorSetVersion        string `json:"factor_set_version,omitempty"`
	FactorSetSHA256         string `json:"factor_set_sha256,omitempty"`
	LongevityMethod         string `json:"longevity_methodology,omitempty"`
	LongevityCoverage       string `json:"longevity_coverage,omitempty"`
	ReceiptSemantics        string `json:"receipt_semantics"`
	EvidenceVerificationDoc string `json:"evidence_verification"`
}

// ExportMetric is one labelled value exactly as the browser view shows it.
type ExportMetric struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// ExportEvidenceRef points at one evidence record by ID and digest. It never
// carries evidence bytes or raw device logs.
type ExportEvidenceRef struct {
	ReferenceID        string `json:"reference_id"`
	Kind               string `json:"kind"`
	DeviceID           string `json:"device_id,omitempty"`
	DeviceName         string `json:"device_name,omitempty"`
	SchemaVersion      string `json:"schema_version,omitempty"`
	SHA256             string `json:"sha256"`
	SizeBytes          uint32 `json:"size_bytes,omitempty"`
	ModelVersion       string `json:"model_version,omitempty"`
	MethodologyVersion string `json:"methodology_version,omitempty"`
	CheckStatus        string `json:"check_status,omitempty"`
	CheckReason        string `json:"check_reason,omitempty"`
	// Expired is true when retention ended; the bytes were then not examined.
	Expired bool `json:"expired"`
}

// ExportManifest is one audit manifest with its live verification and receipt state.
type ExportManifest struct {
	ManifestID           string              `json:"manifest_id"`
	CommitmentID         string              `json:"commitment_id"`
	PolicyVersion        string              `json:"policy_version"`
	CreatedAt            string              `json:"created_at"`
	ExpiresAt            string              `json:"expires_at"`
	Expired              bool                `json:"expired"`
	EvidenceStatus       string              `json:"evidence_status"`
	ReceiptState         string              `json:"receipt_state"`
	ReceiptSummary       string              `json:"receipt_summary,omitempty"`
	Scope                string              `json:"verification_scope"`
	EndpointTruthfulness string              `json:"endpoint_truthfulness"`
	VerifyError          string              `json:"verify_error,omitempty"`
	DeviceCount          int                 `json:"device_count"`
	EvidenceCount        int                 `json:"evidence_count"`
	DeviceIDs            []string            `json:"device_ids"`
	OtherDevicesOmitted  int                 `json:"other_devices_omitted,omitempty"`
	References           []ExportEvidenceRef `json:"evidence_references,omitempty"`
	ReferenceDetailError string              `json:"reference_detail_error,omitempty"`
}

// ExportSection is one lifecycle evaluation (recommendation, sustainability
// or longevity) with status, figures and reasons for any uncertainty.
type ExportSection struct {
	Status  string         `json:"status"`
	Action  string         `json:"action,omitempty"`
	Items   []ExportMetric `json:"items,omitempty"`
	Reasons []string       `json:"reasons,omitempty"`
	Error   string         `json:"error,omitempty"`
}

// ExportDevice is the device lifecycle report, built from the same view model
// the browser renders so the two cannot drift.
type ExportDevice struct {
	DeviceID       string              `json:"device_id"`
	DeviceName     string              `json:"device_name,omitempty"`
	SavedInputs    bool                `json:"saved_inputs"`
	SavedAt        string              `json:"saved_at,omitempty"`
	Recommendation ExportSection       `json:"recommendation"`
	Sustainability ExportSection       `json:"sustainability"`
	Longevity      ExportSection       `json:"longevity"`
	Evidence       []ExportEvidenceRef `json:"cited_evidence,omitempty"`
	Manifests      []ExportManifest    `json:"manifests"`
}

// ReportExport is the bounded on-demand export document.
type ReportExport struct {
	SchemaVersion string            `json:"schema_version"`
	Kind          string            `json:"kind"`
	GeneratedAt   string            `json:"generated_at"`
	Scope         ExportScope       `json:"scope"`
	Methodology   ExportMethodology `json:"methodology"`
	Devices       []ExportDevice    `json:"devices,omitempty"`
	Manifests     []ExportManifest  `json:"manifests,omitempty"`
	// Truncated is true when more manifests matched than the manifest limit.
	Truncated bool     `json:"truncated"`
	Notices   []string `json:"notices"`
}

// IsExportPath reports whether path is one of the export routes.
func IsExportPath(path string) bool {
	if path == "/console/exports/audit-manifests" {
		return true
	}
	rest, ok := strings.CutPrefix(path, "/console/exports/devices/")
	id, tail, found := strings.Cut(rest, "/")
	return ok && found && tail == "lifecycle" && deviceIDPattern.MatchString(id)
}

// ExportFilename returns a safe attachment filename for a report.
func ExportFilename(kind, deviceID string, now time.Time) string {
	name := "device-audit-" + strings.ReplaceAll(kind, "_", "-")
	if deviceID != "" {
		name += "-" + exportFilenameUnsafe.ReplaceAllString(deviceID, "_")
	}
	return name + "-" + now.UTC().Format("20060102T150405Z") + ".json"
}

func exportMethodology() ExportMethodology {
	return ExportMethodology{
		ReceiptSemantics: "Receipt state reports whether the audit commitment is anchored and independently verified. " +
			"Anchoring proves the manifest existed and was not altered; it does not establish that endpoint-reported facts are true.",
		EvidenceVerificationDoc: "Each evidence reference is re-verified live against stored bytes when the export is generated. " +
			"Evidence past retention is marked expired and its bytes were not examined.",
	}
}

func exportNotices(truncated bool) []string {
	notices := []string{
		"Contains evidence references and digests only: no private keys and no raw device logs.",
		"Figures are advisory estimates with the stated uncertainty, not predictions of failure or guarantees.",
	}
	if truncated {
		notices = append(notices, fmt.Sprintf("More than %d manifests matched; narrow the selection to see the rest.", MaxExportManifests))
	}
	return notices
}

func exportExpiredStatus(status string) bool {
	return status == "expired" || status == "evidence_expired"
}

// ParseDeviceExportQuery accepts only an optional longevity window.
func ParseDeviceExportQuery(raw string) (windowDays int, err error) {
	query, perr := url.ParseQuery(raw)
	if perr != nil {
		return 0, ErrExportInvalid
	}
	for key, values := range query {
		if key != "window_days" || len(values) != 1 {
			return 0, ErrExportInvalid
		}
	}
	if !query.Has("window_days") {
		return 0, nil
	}
	days, convErr := strconv.Atoi(query.Get("window_days"))
	if convErr != nil || days < 1 || days > MaxLongevityWindowDays {
		return 0, ErrExportInvalid
	}
	return days, nil
}

// ParseFleetExportQuery accepts repeated device_id (at most MaxExportDevices)
// and a limit between 1 and MaxExportManifests.
func ParseFleetExportQuery(raw string) (deviceIDs []string, limit int, err error) {
	query, perr := url.ParseQuery(raw)
	if perr != nil {
		return nil, 0, ErrExportInvalid
	}
	limit = MaxExportManifests
	for key, values := range query {
		switch key {
		case "device_id":
			seen := map[string]bool{}
			for _, id := range values {
				if !deviceIDPattern.MatchString(id) {
					return nil, 0, ErrExportInvalid
				}
				if !seen[id] {
					seen[id] = true
					deviceIDs = append(deviceIDs, id)
				}
			}
			if len(deviceIDs) > MaxExportDevices {
				return nil, 0, ErrExportInvalid
			}
			sort.Strings(deviceIDs)
		case "limit":
			if len(values) != 1 {
				return nil, 0, ErrExportInvalid
			}
			n, convErr := strconv.Atoi(values[0])
			if convErr != nil || n < 1 || n > MaxExportManifests {
				return nil, 0, ErrExportInvalid
			}
			limit = n
		default:
			return nil, 0, ErrExportInvalid
		}
	}
	return deviceIDs, limit, nil
}

// MarshalExport serializes an export and refuses one over MaxExportBytes.
func MarshalExport(doc *ReportExport) ([]byte, error) {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(data) > MaxExportBytes {
		return nil, ErrExportTooLarge
	}
	return append(data, '\n'), nil
}

// BuildDeviceLifecycleExport builds one device's lifecycle and audit report.
// It reuses BuildDeviceLifecycleView, so the export carries exactly the
// figures, uncertainty and verification the administrator sees in the browser.
func BuildDeviceLifecycleExport(ctx context.Context, store LifecycleConsole, deviceID string, windowDays int, admin bool, now time.Time) (*ReportExport, int, error) {
	query := url.Values{}
	if windowDays > 0 {
		query.Set("window_days", strconv.Itoa(windowDays))
	}
	view, status, err := BuildDeviceLifecycleView(ctx, store, deviceID, query, admin, "", now)
	if view == nil || view.AccessDenied || view.FatalError || status != 200 {
		return nil, status, err
	}
	doc := &ReportExport{
		SchemaVersion: ExportSchemaVersion, Kind: "device_lifecycle", GeneratedAt: now.UTC().Format(time.RFC3339),
		Scope:       ExportScope{DeviceIDs: []string{deviceID}, ManifestLimit: MaxExportManifests, WindowDays: view.WindowDays},
		Methodology: exportMethodology(),
		Notices:     nil,
	}
	doc.Methodology.LifecyclePolicyVersion = view.PolicyVersion
	doc.Methodology.SustainabilityMethod = view.MethodologyVersion
	doc.Methodology.FactorSetVersion = view.FactorSetVersion
	doc.Methodology.FactorSetSHA256 = view.FactorSetSHA256
	doc.Methodology.LongevityMethod = view.LongevityMethod
	doc.Methodology.LongevityCoverage = view.LongevityCoverage

	device := ExportDevice{DeviceID: deviceID, DeviceName: view.DeviceName, SavedInputs: view.HasSavedInputs, SavedAt: view.SavedAt,
		Recommendation: ExportSection{Status: view.RecommendationStatus, Action: view.RecommendationAction,
			Items: exportMetrics(view.RecommendationInputs), Error: view.RecommendationErr},
		Sustainability: ExportSection{Status: view.SustainabilityStatus, Items: exportMetrics(view.SustainabilityItems),
			Reasons: view.SustainabilityReasons, Error: view.SustainabilityErr},
		Longevity: ExportSection{Status: view.LongevityStatus, Items: exportMetrics(view.LongevityItems),
			Reasons: view.LongevityReasons, Error: view.LongevityErr},
	}
	for _, r := range view.Rationales {
		device.Recommendation.Reasons = append(device.Recommendation.Reasons, r.Code)
	}
	for _, c := range view.Citations {
		device.Evidence = append(device.Evidence, ExportEvidenceRef{ReferenceID: c.ID, Kind: c.Kind, SchemaVersion: c.SchemaVersion, SHA256: c.SHA256})
	}
	rows := view.Manifests
	if len(rows) > MaxExportManifests {
		rows, doc.Truncated = rows[:MaxExportManifests], true
	}
	selected := map[string]bool{deviceID: true}
	for _, row := range rows {
		device.Manifests = append(device.Manifests, exportManifest(ctx, store, row, selected, now))
	}
	if device.Manifests == nil {
		device.Manifests = []ExportManifest{}
	}
	doc.Devices = []ExportDevice{device}
	doc.Notices = exportNotices(doc.Truncated)
	return doc, 200, nil
}

// BuildAuditManifestsExport builds the fleet audit report: manifests that
// cover any selected device (or all manifests when none is selected) with
// verification, receipt state and evidence references. References and device
// IDs outside an explicit selection are omitted and counted.
func BuildAuditManifestsExport(ctx context.Context, store LifecycleConsole, deviceIDs []string, limit int, admin bool, now time.Time) (*ReportExport, int, error) {
	view, status, err := BuildAuditManifestsView(ctx, store, admin, now)
	if view == nil || view.AccessDenied || view.ErrorBanner != "" || status != 200 {
		return nil, status, err
	}
	if limit < 1 || limit > MaxExportManifests {
		limit = MaxExportManifests
	}
	selected := map[string]bool{}
	for _, id := range deviceIDs {
		selected[id] = true
	}
	doc := &ReportExport{
		SchemaVersion: ExportSchemaVersion, Kind: "audit_manifests", GeneratedAt: now.UTC().Format(time.RFC3339),
		Scope:       ExportScope{DeviceIDs: deviceIDs, ManifestLimit: limit, DeploymentWide: len(deviceIDs) == 0},
		Methodology: exportMethodology(),
	}
	for _, row := range view.Manifests {
		if len(selected) > 0 && !manifestTouchesSelection(row, selected) {
			continue
		}
		if len(doc.Manifests) >= limit {
			doc.Truncated = true
			break
		}
		doc.Manifests = append(doc.Manifests, exportManifest(ctx, store, row, selected, now))
	}
	doc.Notices = exportNotices(doc.Truncated)
	return doc, 200, nil
}

func manifestTouchesSelection(row LifecycleManifestRow, selected map[string]bool) bool {
	for _, link := range row.DeviceLinks {
		if selected[link.Label] {
			return true
		}
	}
	return false
}

func exportMetrics(rows []LifecycleMetricRow) []ExportMetric {
	out := make([]ExportMetric, 0, len(rows))
	for _, r := range rows {
		out = append(out, ExportMetric{Label: r.Label, Value: r.Value})
	}
	return out
}

// exportManifest renders one manifest row. A non-empty selection restricts the
// device list and the evidence references to the selected devices.
func exportManifest(ctx context.Context, store LifecycleConsole, row LifecycleManifestRow, selected map[string]bool, now time.Time) ExportManifest {
	out := ExportManifest{
		ManifestID: row.ManifestID, CommitmentID: row.CommitmentID, PolicyVersion: row.PolicyVersion,
		CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt, EvidenceStatus: row.EvidenceStatus,
		ReceiptState: row.AnchorState, ReceiptSummary: row.AnchorSummary, Scope: row.Scope,
		EndpointTruthfulness: row.EndpointTruthfulness, VerifyError: row.VerifyError,
		EvidenceCount: row.EvidenceCount, DeviceIDs: []string{},
	}
	out.Expired = exportExpiredStatus(row.EvidenceStatus)
	if t, err := time.Parse(time.RFC3339, row.ExpiresAt); err == nil && !t.After(now) {
		out.Expired = true
	}
	for _, link := range row.DeviceLinks {
		if len(selected) == 0 || selected[link.Label] {
			out.DeviceIDs = append(out.DeviceIDs, link.Label)
		} else {
			out.OtherDevicesOmitted++
		}
	}
	out.DeviceCount = len(row.DeviceLinks)
	detail, _, err := BuildAuditManifestDetailView(ctx, store, row.ManifestID, true, now)
	if err != nil || detail == nil || detail.Detail == nil {
		out.ReferenceDetailError = "evidence reference detail unavailable"
		return out
	}
	for _, ref := range detail.Detail.References {
		if len(selected) > 0 && !selected[ref.DeviceID] {
			continue
		}
		out.References = append(out.References, ExportEvidenceRef{
			ReferenceID: ref.ReferenceID, Kind: ref.Kind, DeviceID: ref.DeviceID, DeviceName: ref.DeviceName, SchemaVersion: ref.SchemaVersion,
			SHA256: ref.SHA256, SizeBytes: ref.SizeBytes, ModelVersion: ref.ModelVersion,
			MethodologyVersion: ref.MethodologyVersion, CheckStatus: ref.CheckStatus, CheckReason: ref.CheckReason,
			Expired: exportExpiredStatus(ref.CheckStatus),
		})
	}
	return out
}
