package webconsole

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	DefaultLongevityWindowDays = 30
	MaxLongevityWindowDays     = 180
	maxCostValue               = 1e9
	maxAgeMonthsValue          = 1200.0
	maxEnergyKWhValue          = 1e6
)

var (
	// ErrLifecycleValidation reports invalid form inputs supplied by an operator.
	ErrLifecycleValidation = errors.New("invalid lifecycle input")
	// ErrLifecycleEvidenceMissing reports an unknown or mismatched audit evidence ID.
	ErrLifecycleEvidenceMissing = errors.New("referenced audit evidence not found or device mismatch")
	// ErrAuditManifestNotFound reports a missing audit manifest ID.
	ErrAuditManifestNotFound = errors.New("audit manifest not found")
	// ErrLifecycleStoreUnavailable reports an unconfigured or unavailable controller backend.
	ErrLifecycleStoreUnavailable = errors.New("lifecycle store unavailable")

	currencyCodePattern = regexp.MustCompile(`^[A-Z]{3}$`)
	manifestIDPattern   = regexp.MustCompile(contracts.OpaqueIDPattern)
)

// LifecycleConsole reads and persists validated device lifecycle inputs and
// evaluates recommendations, sustainability, longevity, and audit manifest
// verification against durable controller state.
type LifecycleConsole interface {
	DeviceLifecycle(ctx context.Context, deviceID string, windowDays int, now time.Time) (DeviceLifecycleSnapshot, error)
	SaveDeviceLifecycleInputs(ctx context.Context, deviceID string, actor contracts.ModelActorV1, update LifecycleInputUpdate, now time.Time) (SavedLifecycleInputs, error)
	AuditManifests(ctx context.Context, now time.Time) ([]AuditManifestSummary, error)
	AuditManifest(ctx context.Context, manifestID string, now time.Time) (AuditManifestDetail, error)
}

// SavedLifecycleInputs mirrors durable per-device lifecycle inputs stored in PostgreSQL.
type SavedLifecycleInputs struct {
	DeviceID                    string
	Saved                       bool
	Inputs                      contracts.CostAgeInputsV2
	Action                      string
	DeviceClass                 string
	PartCategory                *string
	GridRegion                  string
	HorizonMonths               *float64
	CurrentEnergyKWhPerYear     *float64
	ReplacementEnergyKWhPerYear *float64
	TelemetryEvidenceID         *string
	PredictionEvidenceID        *string
	DiagnosticEvidenceIDs       []string
	LongevityWindowDays         int
	UpdatedAt                   *time.Time
	UpdatedBy                   *contracts.ModelActorV1
}

// LifecycleInputUpdate carries validated form values ready for durable persistence.
type LifecycleInputUpdate struct {
	Inputs                      contracts.CostAgeInputsV2
	Action                      string
	DeviceClass                 string
	PartCategory                *string
	GridRegion                  string
	HorizonMonths               *float64
	CurrentEnergyKWhPerYear     *float64
	ReplacementEnergyKWhPerYear *float64
	TelemetryEvidenceID         *string
	PredictionEvidenceID        *string
	DiagnosticEvidenceIDs       []string
	LongevityWindowDays         int
}

// AuditManifestSummary summarizes one audit manifest together with live verification.
type AuditManifestSummary struct {
	ManifestID    string
	CommitmentID  string
	PolicyVersion string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	DeviceIDs     []string
	DeviceNames   map[string]string
	EvidenceCount int
	Verification  contracts.AuditManifestVerificationV1
	VerifyError   string
	AnchorSummary string
}

// AuditManifestDetail holds a full audit manifest record and its live verification.
type AuditManifestDetail struct {
	Record        contracts.AuditManifestRecordV1
	DeviceNames   map[string]string
	Verification  contracts.AuditManifestVerificationV1
	VerifyError   string
	AnchorSummary string
}

// DeviceLifecycleSnapshot is the live controller bundle rendered on the device
// lifecycle & audit inspection page.
type PeripheralConditionSnapshot struct {
	SurveyID                 string
	ReceivedAt               time.Time
	Monitor, Keyboard, Mouse string
}

type DeviceLifecycleSnapshot struct {
	PeripheralCondition            *PeripheralConditionSnapshot
	PeripheralConditionUnavailable bool
	// PeripheralHistory is the device's most recent self-reports, newest
	// first. PeripheralRecommendations is derived from the latest report and
	// its administrator reviews; it is self-report evidence, not telemetry.
	PeripheralHistory         []PeripheralConditionSnapshot
	PeripheralRecommendations *contracts.PeripheralRecommendationsV1
	DeviceID                  string
	DeviceName                string
	EnrolledAt                time.Time
	Saved                     SavedLifecycleInputs
	AvailableEvidence         []contracts.AuditEvidenceV1
	Recommendation            *contracts.LifecycleRecommendationV1
	RecommendationErr         string
	Sustainability            *contracts.SustainabilityAssessmentV1
	SustainabilityErr         string
	Longevity                 *contracts.LongevityEstimateV1
	LongevityErr              string
	Manifests                 []AuditManifestSummary
}

// LifecycleFormState holds exact raw string inputs so valid refreshes and
// rejected POSTs preserve every field identically without truncating or zeroing.
type LifecycleFormState struct {
	Currency                    string
	AgeMonths                   string
	RepairCost                  string
	UpgradeCost                 string
	ReplacementCost             string
	Action                      string
	DeviceClass                 string
	PartCategory                string
	GridRegion                  string
	HorizonMonths               string
	CurrentEnergyKWhPerYear     string
	ReplacementEnergyKWhPerYear string
	TelemetryEvidenceID         string
	PredictionEvidenceID        string
	DiagnosticEvidenceIDs       string
	LongevityWindowDays         string
}

type LifecycleEvidenceOption struct {
	SHA256  string
	ID      string
	Label   string
	Checked bool
}

type LifecycleMetricRow struct {
	Label string
	Value string
	Tone  string
}

type LifecycleCitationRow struct {
	ID            string
	Kind          string
	SchemaVersion string
	SHA256        string
}

type LifecycleRationaleRow struct {
	Code        string
	EvidenceIDs string
}

type LifecycleManifestRow struct {
	ManifestID           string
	URL                  string
	CommitmentID         string
	PolicyVersion        string
	CreatedAt            string
	ExpiresAt            string
	DeviceCount          int
	DeviceLinks          []ScenarioLink
	EvidenceCount        int
	EvidenceStatus       string
	StatusClass          string
	AnchorState          string
	AnchorSummary        string
	Scope                string
	EndpointTruthfulness string
	VerifyError          string
	References           []AuditManifestReferenceRow
}

type AuditManifestReferenceRow struct {
	ReferenceID        string
	Kind               string
	DeviceID           string
	DeviceName         string
	DeviceLifecycleURL string
	SchemaVersion      string
	SHA256             string
	SizeBytes          uint32
	ModelVersion       string
	ModelSHA256        string
	MethodologyVersion string
	CheckStatus        string
	CheckReason        string
	CheckClass         string
}

type LifecycleView struct {
	PeripheralCondition            *PeripheralConditionSnapshot
	PeripheralConditionUnavailable bool
	PeripheralHistory              []PeripheralConditionSnapshot
	PeripheralRecommendations      *contracts.PeripheralRecommendationsV1
	DeviceID                       string
	DeviceName                     string
	DeviceURL                      string
	URL                            string
	CSRFToken                      string
	Admin                          bool
	AccessDenied                   bool
	DeniedTitle                    string
	DeniedMessage                  string
	Notice                         string
	ErrorBanner                    string
	FatalError                     bool
	ValidationErrors               []string
	HasSavedInputs                 bool
	SavedAt                        string
	SavedBy                        string
	WindowDays                     int
	Form                           LifecycleFormState
	TelemetryOptions               []LifecycleEvidenceOption
	PredictionOptions              []LifecycleEvidenceOption
	DiagnosticOptions              []LifecycleEvidenceOption
	RecommendationStatus           string
	RecommendationClass            string
	RecommendationAction           string
	PolicyVersion                  string
	BatchID                        string
	RecommendationInputs           []LifecycleMetricRow
	Rationales                     []LifecycleRationaleRow
	Citations                      []LifecycleCitationRow
	RecommendationErr              string
	SustainabilityStatus           string
	SustainabilityClass            string
	MethodologyVersion             string
	FactorSetVersion               string
	FactorSetSHA256                string
	SustainabilityItems            []LifecycleMetricRow
	SustainabilityReasons          []string
	SustainabilityErr              string
	LongevityStatus                string
	LongevityClass                 string
	LongevityMethod                string
	LongevityCoverage              string
	LongevityItems                 []LifecycleMetricRow
	LongevityReasons               []string
	LongevityErr                   string
	Manifests                      []LifecycleManifestRow
}

type AuditManifestsView struct {
	AccessDenied  bool
	DeniedTitle   string
	DeniedMessage string
	ErrorBanner   string
	Manifests     []LifecycleManifestRow
	Detail        *AuditManifestDetailView
}

type AuditManifestDetailView struct {
	Row             LifecycleManifestRow
	CommitmentSHA   string
	ManifestSHA     string
	ControllerKeyID string
	CreatedBy       string
	CheckedAt       string
	SignatureValid  bool
	References      []AuditManifestReferenceRow
}

// The report keeps months, hours, and the supported horizon in that order.
// Display hours up front so a short estimate is not rounded to zero months.
const longevityTrendStart = 3

func (v LifecycleView) MarshalJSON() ([]byte, error) {
	type readModel LifecycleView
	return json.Marshal(struct {
		readModel
		LongevityHeadline   []LifecycleMetricRow
		LongevityProvenance []LifecycleMetricRow
	}{readModel(v), v.LongevityHeadline(), v.LongevityProvenance()})
}

func (v *LifecycleView) LongevityHeadline() []LifecycleMetricRow {
	n := len(v.LongevityItems)
	return v.LongevityItems[min(n, 1):min(n, longevityTrendStart)]
}

func (v *LifecycleView) LongevityProvenance() []LifecycleMetricRow {
	if len(v.LongevityItems) == 0 {
		return nil
	}
	return append([]LifecycleMetricRow{v.LongevityItems[0]}, v.LongevityItems[min(len(v.LongevityItems), longevityTrendStart):]...)
}

// IsDeviceLifecyclePath reports whether path is /console/devices/{device}/lifecycle.
func IsDeviceLifecyclePath(path string) bool {
	if !strings.HasPrefix(path, "/console/devices/") || !strings.HasSuffix(path, "/lifecycle") {
		return false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(path, "/console/devices/"), "/lifecycle")
	return id != "" && !strings.Contains(id, "/") && deviceIDPattern.MatchString(id)
}

// IsAuditManifestsPath reports whether path targets /console/audit-manifests or one manifest ID.
func IsAuditManifestsPath(path string) bool {
	if path == "/console/audit-manifests" {
		return true
	}
	if !strings.HasPrefix(path, "/console/audit-manifests/") {
		return false
	}
	id := strings.TrimPrefix(path, "/console/audit-manifests/")
	return id != "" && !strings.Contains(id, "/") && manifestIDPattern.MatchString(id)
}

// ParseLifecycleInputForm strictly parses and validates operator lifecycle &
// sustainability form inputs while preserving exact raw strings on error.
func ParseLifecycleInputForm(form url.Values) (LifecycleInputUpdate, LifecycleFormState, []string) {
	raw := LifecycleFormState{
		Currency:                    strings.ToUpper(strings.TrimSpace(form.Get("currency"))),
		AgeMonths:                   strings.TrimSpace(form.Get("age_months")),
		RepairCost:                  strings.TrimSpace(form.Get("repair_cost")),
		UpgradeCost:                 strings.TrimSpace(form.Get("upgrade_cost")),
		ReplacementCost:             strings.TrimSpace(form.Get("replacement_cost")),
		Action:                      strings.TrimSpace(form.Get("action")),
		DeviceClass:                 strings.TrimSpace(form.Get("device_class")),
		PartCategory:                strings.TrimSpace(form.Get("part_category")),
		GridRegion:                  strings.TrimSpace(form.Get("grid_region")),
		HorizonMonths:               strings.TrimSpace(form.Get("horizon_months")),
		CurrentEnergyKWhPerYear:     strings.TrimSpace(form.Get("current_energy_kwh_per_year")),
		ReplacementEnergyKWhPerYear: strings.TrimSpace(form.Get("replacement_energy_kwh_per_year")),
		TelemetryEvidenceID:         strings.TrimSpace(form.Get("telemetry_evidence_id")),
		PredictionEvidenceID:        strings.TrimSpace(form.Get("prediction_evidence_id")),
		DiagnosticEvidenceIDs:       strings.TrimSpace(form.Get("diagnostic_evidence_ids")),
		LongevityWindowDays:         strings.TrimSpace(form.Get("longevity_window_days")),
	}
	if checked := form["diagnostic_evidence_id"]; len(checked) > 0 && raw.DiagnosticEvidenceIDs == "" {
		raw.DiagnosticEvidenceIDs = strings.Join(checked, ", ")
	}

	var errs []string
	parseOptFloat := func(label, s string, min, max float64, strictPositive bool) *float64 {
		if s == "" {
			return nil
		}
		v, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			errs = append(errs, fmt.Sprintf("%s must be a finite number.", label))
			return nil
		}
		if strictPositive && v <= min {
			errs = append(errs, fmt.Sprintf("%s must be greater than %g.", label, min))
			return nil
		}
		if !strictPositive && v < min {
			errs = append(errs, fmt.Sprintf("%s must be >= %g.", label, min))
			return nil
		}
		if v > max {
			errs = append(errs, fmt.Sprintf("%s must be <= %g.", label, max))
			return nil
		}
		return &v
	}

	age := parseOptFloat("Age (months)", raw.AgeMonths, 0, maxAgeMonthsValue, false)
	repair := parseOptFloat("Repair cost", raw.RepairCost, 0, maxCostValue, false)
	upgrade := parseOptFloat("Upgrade cost", raw.UpgradeCost, 0, maxCostValue, false)
	replacement := parseOptFloat("Replacement cost", raw.ReplacementCost, 0, maxCostValue, false)

	if raw.Currency != "" && !currencyCodePattern.MatchString(raw.Currency) {
		errs = append(errs, "Currency must be a 3-letter uppercase code such as USD or EUR.")
	}
	hasAnyCost := repair != nil || upgrade != nil || replacement != nil
	if hasAnyCost && raw.Currency == "" {
		errs = append(errs, "Currency is required when any repair, upgrade, or replacement cost is supplied.")
	}

	switch raw.Action {
	case "", "retain", "repair", "upgrade", "replace":
	default:
		errs = append(errs, "Comparison action must be retain, repair, upgrade, or replace.")
	}
	if len(raw.DeviceClass) > 128 {
		errs = append(errs, "Device class must not exceed 128 characters.")
	}
	if len(raw.PartCategory) > 128 {
		errs = append(errs, "Part category must not exceed 128 characters.")
	}
	if len(raw.GridRegion) > 128 {
		errs = append(errs, "Grid region must not exceed 128 characters.")
	}
	horizon := parseOptFloat("Horizon (months)", raw.HorizonMonths, 0, maxAgeMonthsValue, true)
	curEnergy := parseOptFloat("Current energy (kWh/yr)", raw.CurrentEnergyKWhPerYear, 0, maxEnergyKWhValue, false)
	repEnergy := parseOptFloat("Replacement energy (kWh/yr)", raw.ReplacementEnergyKWhPerYear, 0, maxEnergyKWhValue, false)

	var partPtr *string
	if raw.PartCategory != "" {
		p := raw.PartCategory
		partPtr = &p
	}

	var telPtr *string
	if raw.TelemetryEvidenceID != "" {
		if !deviceIDPattern.MatchString(raw.TelemetryEvidenceID) {
			errs = append(errs, "Telemetry evidence ID contains invalid characters.")
		} else {
			v := raw.TelemetryEvidenceID
			telPtr = &v
		}
	}
	var predPtr *string
	if raw.PredictionEvidenceID != "" {
		if !deviceIDPattern.MatchString(raw.PredictionEvidenceID) {
			errs = append(errs, "Prediction evidence ID contains invalid characters.")
		} else {
			v := raw.PredictionEvidenceID
			predPtr = &v
		}
	}

	diagIDs := parseDiagnosticEvidenceIDs(raw.DiagnosticEvidenceIDs, form["diagnostic_evidence_id"], &errs)
	raw.DiagnosticEvidenceIDs = strings.Join(diagIDs, ", ")

	windowDays := DefaultLongevityWindowDays
	if raw.LongevityWindowDays != "" {
		d, err := strconv.Atoi(raw.LongevityWindowDays)
		if err != nil || d < 1 || d > MaxLongevityWindowDays {
			errs = append(errs, fmt.Sprintf("Longevity window must be an integer between 1 and %d days.", MaxLongevityWindowDays))
		} else {
			windowDays = d
		}
	} else {
		raw.LongevityWindowDays = strconv.Itoa(DefaultLongevityWindowDays)
	}

	update := LifecycleInputUpdate{
		Inputs: contracts.CostAgeInputsV2{
			AgeMonths:            age,
			Currency:             raw.Currency,
			RepairCostMajor:      repair,
			UpgradeCostMajor:     upgrade,
			ReplacementCostMajor: replacement,
		},
		Action:                      raw.Action,
		DeviceClass:                 raw.DeviceClass,
		PartCategory:                partPtr,
		GridRegion:                  raw.GridRegion,
		HorizonMonths:               horizon,
		CurrentEnergyKWhPerYear:     curEnergy,
		ReplacementEnergyKWhPerYear: repEnergy,
		TelemetryEvidenceID:         telPtr,
		PredictionEvidenceID:        predPtr,
		DiagnosticEvidenceIDs:       diagIDs,
		LongevityWindowDays:         windowDays,
	}
	return update, raw, errs
}

func parseDiagnosticEvidenceIDs(text string, checkboxes []string, errs *[]string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if !deviceIDPattern.MatchString(id) {
			*errs = append(*errs, fmt.Sprintf("Diagnostic evidence ID %q is invalid.", id))
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, id := range checkboxes {
		add(id)
	}
	if text != "" {
		for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
		}) {
			add(tok)
		}
	}
	if len(out) > contracts.LifecycleRecommendationMaxDiagnosticsV1 {
		*errs = append(*errs, fmt.Sprintf("At most %d diagnostic evidence IDs may be attached.", contracts.LifecycleRecommendationMaxDiagnosticsV1))
	}
	return out
}

// FormStateFromSaved converts persisted inputs to exact raw form strings.
func FormStateFromSaved(s SavedLifecycleInputs) LifecycleFormState {
	fmtOpt := func(v *float64) string {
		if v == nil {
			return ""
		}
		return strconv.FormatFloat(*v, 'f', -1, 64)
	}
	part := ""
	if s.PartCategory != nil {
		part = *s.PartCategory
	}
	tel := ""
	if s.TelemetryEvidenceID != nil {
		tel = *s.TelemetryEvidenceID
	}
	pred := ""
	if s.PredictionEvidenceID != nil {
		pred = *s.PredictionEvidenceID
	}
	windowDays := s.LongevityWindowDays
	if windowDays <= 0 {
		windowDays = DefaultLongevityWindowDays
	}
	return LifecycleFormState{
		Currency:                    s.Inputs.Currency,
		AgeMonths:                   fmtOpt(s.Inputs.AgeMonths),
		RepairCost:                  fmtOpt(s.Inputs.RepairCostMajor),
		UpgradeCost:                 fmtOpt(s.Inputs.UpgradeCostMajor),
		ReplacementCost:             fmtOpt(s.Inputs.ReplacementCostMajor),
		Action:                      s.Action,
		DeviceClass:                 s.DeviceClass,
		PartCategory:                part,
		GridRegion:                  s.GridRegion,
		HorizonMonths:               fmtOpt(s.HorizonMonths),
		CurrentEnergyKWhPerYear:     fmtOpt(s.CurrentEnergyKWhPerYear),
		ReplacementEnergyKWhPerYear: fmtOpt(s.ReplacementEnergyKWhPerYear),
		TelemetryEvidenceID:         tel,
		PredictionEvidenceID:        pred,
		DiagnosticEvidenceIDs:       strings.Join(s.DiagnosticEvidenceIDs, ", "),
		LongevityWindowDays:         strconv.Itoa(windowDays),
	}
}

// BuildDeviceLifecycleView evaluates and formats one device's lifecycle & audit
// workspace from a live controller snapshot.
func BuildDeviceLifecycleView(
	ctx context.Context,
	store LifecycleConsole,
	deviceID string,
	query url.Values,
	admin bool,
	csrf string,
	now time.Time,
) (*LifecycleView, int, error) {
	deviceURL := "/console/devices/" + url.PathEscape(deviceID)
	base := &LifecycleView{
		DeviceID:  deviceID,
		DeviceURL: deviceURL,
		URL:       deviceURL + "/lifecycle",
		CSRFToken: csrf,
		Admin:     admin,
	}
	if !deviceIDPattern.MatchString(deviceID) {
		base.ErrorBanner = ErrDeviceNotFound.Error()
		base.FatalError = true
		return base, 404, ErrDeviceNotFound
	}
	if !admin {
		base.AccessDenied = true
		base.DeniedTitle = "Lifecycle and audit report access denied"
		base.DeniedMessage = "Administrator role is required to inspect manifest provenance, verification digests, and validated lifecycle controls."
		return base, 403, nil
	}
	if store == nil {
		base.ErrorBanner = "Lifecycle analysis is not configured on this controller."
		base.FatalError = true
		return base, 503, ErrLifecycleStoreUnavailable
	}
	windowDays := 0
	if rawDays := strings.TrimSpace(query.Get("window_days")); rawDays != "" {
		parsed, err := strconv.Atoi(rawDays)
		if err != nil || parsed < 1 || parsed > MaxLongevityWindowDays {
			base.ErrorBanner = fmt.Sprintf("Invalid longevity window %q: must be between 1 and %d days.", rawDays, MaxLongevityWindowDays)
			windowDays = DefaultLongevityWindowDays
		} else {
			windowDays = parsed
		}
	}
	snap, err := store.DeviceLifecycle(ctx, deviceID, windowDays, now)
	if err != nil {
		base.ErrorBanner = err.Error()
		base.FatalError = true
		return base, lifecycleStoreHTTPStatus(err), err
	}
	form := FormStateFromSaved(snap.Saved)
	populateLifecycleView(base, snap, form)
	if query.Get("saved") == "1" && base.ErrorBanner == "" {
		base.Notice = "Validated lifecycle inputs saved and evaluations refreshed."
	}
	return base, 200, nil
}

// BuildLifecycleValidationErrorView renders an actionable 400 state preserving
// submitted form strings alongside the current saved evaluation state.
func BuildLifecycleValidationErrorView(
	ctx context.Context,
	store LifecycleConsole,
	deviceID string,
	admin bool,
	csrf string,
	submittedForm LifecycleFormState,
	validationErrs []string,
	now time.Time,
) (*LifecycleView, int, error) {
	deviceURL := "/console/devices/" + url.PathEscape(deviceID)
	base := &LifecycleView{
		DeviceID:         deviceID,
		DeviceURL:        deviceURL,
		URL:              deviceURL + "/lifecycle",
		CSRFToken:        csrf,
		Admin:            admin,
		ValidationErrors: validationErrs,
		ErrorBanner:      "Submitted lifecycle inputs were rejected; previously saved inputs remain unchanged.",
	}
	if !admin {
		base.AccessDenied = true
		base.DeniedTitle = "Lifecycle edit denied"
		base.DeniedMessage = "Administrator role is required to edit validated lifecycle inputs or run lifecycle evaluations."
		return base, 403, nil
	}
	if store == nil {
		base.ErrorBanner = "Lifecycle analysis is not configured on this controller."
		base.FatalError = true
		return base, 503, ErrLifecycleStoreUnavailable
	}
	snap, err := store.DeviceLifecycle(ctx, deviceID, 0, now)
	if err != nil {
		base.ErrorBanner = err.Error()
		base.FatalError = true
		return base, lifecycleStoreHTTPStatus(err), err
	}
	populateLifecycleView(base, snap, submittedForm)
	return base, 400, nil
}

// BuildLifecycleActionFailureView renders actionable 400/404/503 feedback when
// persisting validated inputs fails in the controller repository.
func BuildLifecycleActionFailureView(
	ctx context.Context,
	store LifecycleConsole,
	deviceID string,
	csrf string,
	submittedForm LifecycleFormState,
	saveErr error,
	now time.Time,
) (*LifecycleView, int, error) {
	status := lifecycleStoreHTTPStatus(saveErr)
	view, _, err := BuildLifecycleValidationErrorView(ctx, store, deviceID, true, csrf, submittedForm, []string{saveErr.Error()}, now)
	if err != nil && status >= 500 {
		return view, status, err
	}
	return view, status, nil
}

func populateLifecycleView(v *LifecycleView, snap DeviceLifecycleSnapshot, form LifecycleFormState) {
	v.DeviceName = snap.DeviceName
	v.PeripheralCondition = snap.PeripheralCondition
	v.PeripheralConditionUnavailable = snap.PeripheralConditionUnavailable
	v.PeripheralHistory = snap.PeripheralHistory
	v.PeripheralRecommendations = snap.PeripheralRecommendations
	v.HasSavedInputs = snap.Saved.Saved
	if snap.Saved.UpdatedAt != nil {
		v.SavedAt = formatConsoleTime(*snap.Saved.UpdatedAt)
	}
	if snap.Saved.UpdatedBy != nil {
		v.SavedBy = snap.Saved.UpdatedBy.Subject
	}
	v.WindowDays = snap.Saved.LongevityWindowDays
	if v.WindowDays <= 0 {
		v.WindowDays = DefaultLongevityWindowDays
	}
	v.Form = form

	diagChecked := make(map[string]bool)
	for _, tok := range strings.FieldsFunc(form.DiagnosticEvidenceIDs, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	}) {
		diagChecked[strings.TrimSpace(tok)] = true
	}
	for _, ev := range snap.AvailableEvidence {
		label := fmt.Sprintf("%s (%s)", ev.EvidenceID, formatConsoleTime(ev.StoredAt))
		opt := LifecycleEvidenceOption{ID: ev.EvidenceID, Label: label, SHA256: ev.SHA256}
		switch ev.Kind {
		case contracts.AuditEvidenceTelemetry:
			opt.Checked = form.TelemetryEvidenceID == ev.EvidenceID
			v.TelemetryOptions = append(v.TelemetryOptions, opt)
		case contracts.AuditEvidencePrediction:
			opt.Checked = form.PredictionEvidenceID == ev.EvidenceID
			v.PredictionOptions = append(v.PredictionOptions, opt)
		case contracts.AuditEvidenceDiagnostic:
			opt.Checked = diagChecked[ev.EvidenceID]
			v.DiagnosticOptions = append(v.DiagnosticOptions, opt)
		}
	}

	// Recommendation
	if snap.RecommendationErr != "" {
		v.RecommendationStatus = "unavailable"
		v.RecommendationClass = "failed"
		v.RecommendationAction = "insufficient_evidence"
		v.RecommendationErr = snap.RecommendationErr
	} else if rec := snap.Recommendation; rec != nil {
		v.PolicyVersion = rec.PolicyVersion
		v.BatchID = rec.Recommendation.BatchID
		v.RecommendationAction = rec.Recommendation.Action
		if rec.Recommendation.Action == "insufficient_evidence" {
			v.RecommendationStatus = "insufficient_evidence"
			v.RecommendationClass = "blocked"
		} else {
			v.RecommendationStatus = "evaluated"
			v.RecommendationClass = "current"
		}
		cur := rec.Recommendation.Inputs.Currency
		if cur == "" {
			cur = "not specified"
		}
		v.RecommendationInputs = []LifecycleMetricRow{
			{Label: "Currency", Value: cur},
			{Label: "Age", Value: fmtOptionalUnit(rec.Recommendation.Inputs.AgeMonths, "months", "%.1f")},
			{Label: "Repair cost", Value: fmtOptionalCurrency(rec.Recommendation.Inputs.RepairCostMajor, rec.Recommendation.Inputs.Currency)},
			{Label: "Upgrade cost", Value: fmtOptionalCurrency(rec.Recommendation.Inputs.UpgradeCostMajor, rec.Recommendation.Inputs.Currency)},
			{Label: "Replacement cost", Value: fmtOptionalCurrency(rec.Recommendation.Inputs.ReplacementCostMajor, rec.Recommendation.Inputs.Currency)},
		}
		for _, r := range rec.Rationale {
			evIDs := "none"
			if len(r.EvidenceIDs) > 0 {
				evIDs = strings.Join(r.EvidenceIDs, ", ")
			}
			v.Rationales = append(v.Rationales, LifecycleRationaleRow{Code: r.Code, EvidenceIDs: evIDs})
		}
		for _, c := range rec.Evidence {
			v.Citations = append(v.Citations, LifecycleCitationRow{
				ID:            c.EvidenceID,
				Kind:          string(c.Kind),
				SchemaVersion: c.SchemaVersion,
				SHA256:        c.SHA256,
			})
		}
	}

	// Sustainability
	if snap.SustainabilityErr != "" {
		v.SustainabilityStatus = "unavailable"
		v.SustainabilityClass = "failed"
		v.MethodologyVersion = contracts.SustainabilityMethodologyV1
		v.SustainabilityErr = snap.SustainabilityErr
	} else if sus := snap.Sustainability; sus != nil {
		v.MethodologyVersion = sus.MethodologyVersion
		v.SustainabilityStatus = sus.Status
		if sus.Status == "complete" {
			v.SustainabilityClass = "current"
		} else {
			v.SustainabilityClass = "blocked"
		}
		if sus.FactorSetVersion != nil {
			v.FactorSetVersion = *sus.FactorSetVersion
		} else {
			v.FactorSetVersion = "Not loaded"
		}
		if sus.FactorSetSHA256 != nil {
			v.FactorSetSHA256 = *sus.FactorSetSHA256
		} else {
			v.FactorSetSHA256 = "None"
		}
		v.SustainabilityReasons = append([]string(nil), sus.Reasons...)
		v.SustainabilityItems = []LifecycleMetricRow{
			{
				Label: "Sustainability score (0-100)",
				Value: fmtSustainabilityInterval(sus.ScorePercent, "%", "%.1f", "Not assessed"),
			},
			{
				Label: "Carbon avoided",
				Value: fmtSustainabilityInterval(sus.CarbonAvoidedKGCO2e, " kg CO2e", "%.2f", "Not assessed"),
			},
			{
				Label: "E-waste avoided",
				Value: fmtSustainabilityInterval(sus.EWasteAvoidedKG, " kg", "%.2f", "Not assessed"),
			},
		}
	}

	// Longevity
	if snap.LongevityErr != "" {
		v.LongevityStatus = "unavailable"
		v.LongevityClass = "failed"
		v.LongevityMethod = contracts.LongevityMethodologyV1
		v.LongevityErr = snap.LongevityErr
	} else if lon := snap.Longevity; lon != nil {
		v.LongevityMethod = lon.MethodologyVersion
		v.LongevityStatus = lon.Status
		switch lon.Status {
		case "complete":
			v.LongevityClass = "current"
		case "horizon_limited":
			v.LongevityClass = "blocked"
		default:
			v.LongevityClass = "blocked"
		}
		v.LongevityReasons = append([]string(nil), lon.Reasons...)
		if lon.NominalCoverage != nil {
			v.LongevityCoverage = fmt.Sprintf("%.0f%% nominal coverage (uncalibrated model assumption, not an empirical confidence bound or failure date)", *lon.NominalCoverage*100)
		} else {
			v.LongevityCoverage = "Not assessed"
		}
		horizonText := "Not available"
		if lon.SupportedHorizonHours != nil {
			horizonText = fmt.Sprintf("%.1f hours", *lon.SupportedHorizonHours)
		}
		diagText := fmt.Sprintf("%d succeeded, %d non-succeeded", lon.Diagnostics.Succeeded, lon.Diagnostics.Other)
		modelText := "None"
		if lon.Trend.Model != nil {
			modelText = fmt.Sprintf("%s (%s)", lon.Trend.Model.Version, shortSHA(lon.Trend.Model.SHA256))
		}
		v.LongevityItems = []LifecycleMetricRow{
			{
				Label: "Estimated remaining life (months)",
				Value: fmtLongevityInterval(lon.RemainingLifeMonths, "months", "%.1f"),
			},
			{
				Label: "Estimated remaining life (hours)",
				Value: fmtLongevityInterval(lon.RemainingLifeHours, "hours", "%.0f"),
			},
			{Label: "Supported horizon", Value: horizonText},
			{Label: "Hazard predictions used", Value: fmt.Sprintf("%d of %d records (%.1f h span)", lon.Trend.PointsUsed, lon.Trend.RecordsRead, lon.Trend.SpanHours)},
			{Label: "Model provenance", Value: modelText},
			{Label: "Window diagnostics", Value: diagText},
		}
	}

	for _, m := range snap.Manifests {
		v.Manifests = append(v.Manifests, manifestSummaryToRow(m))
	}
}

// BuildAuditManifestsView builds /console/audit-manifests list page (admin-only).
func BuildAuditManifestsView(ctx context.Context, store LifecycleConsole, admin bool, now time.Time) (*AuditManifestsView, int, error) {
	if !admin {
		return &AuditManifestsView{
			AccessDenied:  true,
			DeniedTitle:   "Audit report access denied",
			DeniedMessage: "Administrator role is required to inspect signed audit manifests, verification statuses, and evidence provenance.",
		}, 403, nil
	}
	if store == nil {
		return &AuditManifestsView{ErrorBanner: "Audit manifest inspection is not configured on this controller."}, 503, ErrLifecycleStoreUnavailable
	}
	items, err := store.AuditManifests(ctx, now)
	if err != nil {
		return &AuditManifestsView{ErrorBanner: err.Error()}, lifecycleStoreHTTPStatus(err), err
	}
	view := &AuditManifestsView{}
	for _, item := range items {
		view.Manifests = append(view.Manifests, manifestSummaryToRow(item))
	}
	return view, 200, nil
}

// BuildAuditManifestDetailView builds /console/audit-manifests/{id} detail page.
func BuildAuditManifestDetailView(ctx context.Context, store LifecycleConsole, manifestID string, admin bool, now time.Time) (*AuditManifestsView, int, error) {
	if !admin {
		return &AuditManifestsView{
			AccessDenied:  true,
			DeniedTitle:   "Audit report access denied",
			DeniedMessage: "Administrator role is required to inspect signed audit manifest contents and verification details.",
		}, 403, nil
	}
	if !manifestIDPattern.MatchString(manifestID) {
		return &AuditManifestsView{ErrorBanner: ErrAuditManifestNotFound.Error()}, 404, ErrAuditManifestNotFound
	}
	if store == nil {
		return &AuditManifestsView{ErrorBanner: "Audit manifest inspection is not configured on this controller."}, 503, ErrLifecycleStoreUnavailable
	}
	detail, err := store.AuditManifest(ctx, manifestID, now)
	if err != nil {
		return &AuditManifestsView{ErrorBanner: err.Error()}, lifecycleStoreHTTPStatus(err), err
	}
	checkByRef := make(map[string]contracts.AuditReferenceCheckV1, len(detail.Verification.References))
	for _, chk := range detail.Verification.References {
		checkByRef[chk.ReferenceID] = chk
	}
	var devSet = make(map[string]struct{})
	var devIDs []string
	var refs []AuditManifestReferenceRow
	for _, b := range detail.Record.Basis {
		if _, ok := devSet[b.DeviceID]; !ok {
			devSet[b.DeviceID] = struct{}{}
			devIDs = append(devIDs, b.DeviceID)
		}
		mv := "none (methodology-only)"
		if b.ModelVersion != nil {
			mv = *b.ModelVersion
		}
		ms := "none"
		if b.ModelSHA256 != nil {
			ms = *b.ModelSHA256
		}
		chk := checkByRef[b.ReferenceID]
		chkStatus := string(chk.Status)
		if chkStatus == "" {
			chkStatus = detail.Verification.EvidenceStatus
		}
		chkClass := "current"
		if chkStatus != string(contracts.AuditReferenceVerified) {
			chkClass = "denied"
		}
		refs = append(refs, AuditManifestReferenceRow{
			ReferenceID:        b.ReferenceID,
			Kind:               string(b.Kind),
			DeviceID:           b.DeviceID,
			DeviceName:         detail.DeviceNames[b.DeviceID],
			DeviceLifecycleURL: "/console/devices/" + url.PathEscape(b.DeviceID) + "/lifecycle",
			SchemaVersion:      b.EvidenceSchemaVersion,
			SHA256:             b.SHA256,
			SizeBytes:          b.SizeBytes,
			ModelVersion:       mv,
			ModelSHA256:        ms,
			MethodologyVersion: b.MethodologyVersion,
			CheckStatus:        chkStatus,
			CheckReason:        chk.Reason,
			CheckClass:         chkClass,
		})
	}
	summary := AuditManifestSummary{
		ManifestID:    detail.Record.ManifestID,
		CommitmentID:  detail.Record.Commitment.CommitmentID,
		PolicyVersion: detail.Record.Manifest.PolicyVersion,
		CreatedAt:     detail.Record.CreatedAt,
		DeviceIDs:     devIDs,
		EvidenceCount: len(detail.Record.Basis),
		Verification:  detail.Verification,
		VerifyError:   detail.VerifyError,
		AnchorSummary: detail.AnchorSummary,
	}
	if exp, err := time.Parse(time.RFC3339, detail.Record.Manifest.ExpiresAt); err == nil {
		summary.ExpiresAt = exp
	}
	row := manifestSummaryToRow(summary)
	return &AuditManifestsView{
		Detail: &AuditManifestDetailView{
			Row:             row,
			CommitmentSHA:   detail.Record.Commitment.CommitmentSHA256,
			ManifestSHA:     detail.Record.ManifestSHA256,
			ControllerKeyID: detail.Record.Manifest.ControllerKeyID,
			CreatedBy:       detail.Record.CreatedBy.Subject,
			CheckedAt:       formatConsoleTime(detail.Verification.CheckedAt),
			SignatureValid:  detail.Verification.EvidenceStatus != "invalid_signature" && detail.VerifyError == "",
			References:      refs,
		},
	}, 200, nil
}

func manifestSummaryToRow(m AuditManifestSummary) LifecycleManifestRow {
	status := m.Verification.EvidenceStatus
	if status == "" && m.VerifyError != "" {
		status = "verification_error"
	}
	statusClass := "current"
	if status != "verified" || m.VerifyError != "" {
		statusClass = "denied"
	}
	scope := m.Verification.Scope
	if scope == "" {
		scope = "integrity_only"
	}
	truth := m.Verification.Truthfulness
	if truth == "" {
		truth = "not_established"
	}
	anchorState := m.Verification.AnchorState
	if anchorState == "" {
		anchorState = "unverified"
	}
	var devLinks []ScenarioLink
	for _, id := range m.DeviceIDs {
		devLinks = append(devLinks, ScenarioLink{
			Label: id,
			URL:   "/console/devices/" + url.PathEscape(id) + "/lifecycle",
		})
	}
	return LifecycleManifestRow{
		ManifestID:           m.ManifestID,
		URL:                  "/console/audit-manifests/" + url.PathEscape(m.ManifestID),
		CommitmentID:         m.CommitmentID,
		PolicyVersion:        m.PolicyVersion,
		CreatedAt:            formatConsoleTime(m.CreatedAt),
		ExpiresAt:            formatConsoleTime(m.ExpiresAt),
		DeviceCount:          len(m.DeviceIDs),
		DeviceLinks:          devLinks,
		EvidenceCount:        m.EvidenceCount,
		EvidenceStatus:       status,
		StatusClass:          statusClass,
		AnchorState:          anchorState,
		AnchorSummary:        m.AnchorSummary,
		Scope:                scope,
		EndpointTruthfulness: truth,
		VerifyError:          m.VerifyError,
	}
}

func lifecycleStoreHTTPStatus(err error) int {
	switch {
	case errors.Is(err, ErrDeviceNotFound), errors.Is(err, ErrAuditManifestNotFound):
		return 404
	case errors.Is(err, ErrLifecycleValidation), errors.Is(err, ErrLifecycleEvidenceMissing):
		return 400
	case errors.Is(err, ErrLifecycleStoreUnavailable):
		return 503
	default:
		return 500
	}
}

func fmtOptionalUnit(val *float64, unit, layout string) string {
	if val == nil {
		return "Not provided"
	}
	return fmt.Sprintf(layout+" %s", *val, unit)
}

func fmtOptionalCurrency(val *float64, currency string) string {
	if val == nil {
		return "Not provided"
	}
	if currency == "" {
		return fmt.Sprintf("%.2f", *val)
	}
	return fmt.Sprintf("%.2f %s", *val, currency)
}

func fmtSustainabilityInterval(iv *contracts.SustainabilityIntervalV1, unit, layout, emptyText string) string {
	if iv == nil {
		return emptyText
	}
	return fmt.Sprintf(layout+"%s (conservative range "+layout+" – "+layout+"%s)",
		iv.Point, unit, iv.Low, iv.High, unit)
}

func fmtLongevityInterval(iv *contracts.LongevityIntervalV1, unit, layout string) string {
	if iv == nil {
		return "Insufficient evidence"
	}
	if iv.Point == nil || iv.High == nil {
		return fmt.Sprintf(">= "+layout+" %s (lower bound only; exceeds supported horizon)", iv.Low, unit)
	}
	return fmt.Sprintf(layout+" %s (range "+layout+" – "+layout+" %s)", *iv.Point, unit, iv.Low, *iv.High, unit)
}

func shortSHA(digest string) string {
	if len(digest) <= 16 {
		return digest
	}
	return digest[:16] + "..."
}
