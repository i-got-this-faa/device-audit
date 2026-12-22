package controller

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

var (
	lifecycleCurrencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)
	lifecycleOpaqueIDPattern = regexp.MustCompile(contracts.OpaqueIDPattern)
)

// LifecycleConsoleAdapter backs webconsole.LifecycleConsole using durable
// PostgreSQL storage, live lifecycle evaluators, and live manifest verification.
type LifecycleConsoleAdapter struct {
	repo        *PostgresRepository
	auditPubKey ed25519.PublicKey
	factors     *lifecycle.FactorSet
}

// ConsoleLifecycle returns the console lifecycle/audit reader/editor backed by PostgresRepository.
func (s *PostgresRepository) ConsoleLifecycle(auditPubKey ed25519.PublicKey, factors *lifecycle.FactorSet) webconsole.LifecycleConsole {
	return &LifecycleConsoleAdapter{
		repo:        s,
		auditPubKey: auditPubKey,
		factors:     factors,
	}
}

// SaveDeviceLifecycleInputs validates and durably persists validated per-device
// cost, age, sustainability scenario, and audit evidence selections.
func (a *LifecycleConsoleAdapter) SaveDeviceLifecycleInputs(
	ctx context.Context,
	deviceID string,
	actor contracts.ModelActorV1,
	update webconsole.LifecycleInputUpdate,
	_ time.Time,
) (webconsole.SavedLifecycleInputs, error) {
	if a == nil || a.repo == nil || a.repo.db == nil {
		return webconsole.SavedLifecycleInputs{}, webconsole.ErrLifecycleStoreUnavailable
	}
	if !lifecycleOpaqueIDPattern.MatchString(deviceID) {
		return webconsole.SavedLifecycleInputs{}, webconsole.ErrDeviceNotFound
	}
	if strings.TrimSpace(actor.Issuer) == "" || strings.TrimSpace(actor.Subject) == "" {
		return webconsole.SavedLifecycleInputs{}, fmt.Errorf("%w: authenticated actor is required", webconsole.ErrLifecycleValidation)
	}
	if err := validateLifecycleUpdate(update); err != nil {
		return webconsole.SavedLifecycleInputs{}, err
	}

	var enrolledAt time.Time
	err := a.repo.db.QueryRowContext(ctx,
		`SELECT enrolled_at FROM device_enrollments WHERE deployment_id = $1 AND device_id = $2`,
		a.repo.deploymentID, deviceID,
	).Scan(&enrolledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return webconsole.SavedLifecycleInputs{}, webconsole.ErrDeviceNotFound
	}
	if err != nil {
		return webconsole.SavedLifecycleInputs{}, repositoryReadError(err)
	}

	if err := a.verifyDeviceEvidenceBinding(ctx, deviceID, contracts.AuditEvidenceTelemetry, update.TelemetryEvidenceID); err != nil {
		return webconsole.SavedLifecycleInputs{}, err
	}
	if err := a.verifyDeviceEvidenceBinding(ctx, deviceID, contracts.AuditEvidencePrediction, update.PredictionEvidenceID); err != nil {
		return webconsole.SavedLifecycleInputs{}, err
	}
	for _, diagID := range update.DiagnosticEvidenceIDs {
		id := diagID
		if err := a.verifyDeviceEvidenceBinding(ctx, deviceID, contracts.AuditEvidenceDiagnostic, &id); err != nil {
			return webconsole.SavedLifecycleInputs{}, err
		}
	}

	diagJSON, err := json.Marshal(nonNilStrings(update.DiagnosticEvidenceIDs))
	if err != nil {
		return webconsole.SavedLifecycleInputs{}, err
	}
	updatedAt := a.repo.now().UTC()
	var curOpt *string
	if update.Inputs.Currency != "" {
		c := update.Inputs.Currency
		curOpt = &c
	}
	var actionOpt, classOpt, regionOpt *string
	if update.Action != "" {
		v := update.Action
		actionOpt = &v
	}
	if update.DeviceClass != "" {
		v := update.DeviceClass
		classOpt = &v
	}
	if update.GridRegion != "" {
		v := update.GridRegion
		regionOpt = &v
	}

	_, err = a.repo.db.ExecContext(ctx, `
INSERT INTO device_lifecycle_inputs (
	deployment_id, device_id, currency, age_months, repair_cost, upgrade_cost, replacement_cost,
	scenario_action, device_class, part_category, grid_region, horizon_months,
	current_energy_kwh_per_year, replacement_energy_kwh_per_year,
	telemetry_evidence_id, prediction_evidence_id, diagnostic_evidence_ids, longevity_window_days,
	updated_at, updated_by_issuer, updated_by_subject
) VALUES (
	$1, $2, $3, $4, $5, $6, $7,
	$8, $9, $10, $11, $12,
	$13, $14,
	$15, $16, $17, $18,
	$19, $20, $21
)
ON CONFLICT (deployment_id, device_id) DO UPDATE SET
	currency = EXCLUDED.currency,
	age_months = EXCLUDED.age_months,
	repair_cost = EXCLUDED.repair_cost,
	upgrade_cost = EXCLUDED.upgrade_cost,
	replacement_cost = EXCLUDED.replacement_cost,
	scenario_action = EXCLUDED.scenario_action,
	device_class = EXCLUDED.device_class,
	part_category = EXCLUDED.part_category,
	grid_region = EXCLUDED.grid_region,
	horizon_months = EXCLUDED.horizon_months,
	current_energy_kwh_per_year = EXCLUDED.current_energy_kwh_per_year,
	replacement_energy_kwh_per_year = EXCLUDED.replacement_energy_kwh_per_year,
	telemetry_evidence_id = EXCLUDED.telemetry_evidence_id,
	prediction_evidence_id = EXCLUDED.prediction_evidence_id,
	diagnostic_evidence_ids = EXCLUDED.diagnostic_evidence_ids,
	longevity_window_days = EXCLUDED.longevity_window_days,
	updated_at = EXCLUDED.updated_at,
	updated_by_issuer = EXCLUDED.updated_by_issuer,
	updated_by_subject = EXCLUDED.updated_by_subject`,
		a.repo.deploymentID, deviceID, curOpt, update.Inputs.AgeMonths, update.Inputs.RepairCostMajor, update.Inputs.UpgradeCostMajor, update.Inputs.ReplacementCostMajor,
		actionOpt, classOpt, update.PartCategory, regionOpt, update.HorizonMonths,
		update.CurrentEnergyKWhPerYear, update.ReplacementEnergyKWhPerYear,
		update.TelemetryEvidenceID, update.PredictionEvidenceID, diagJSON, update.LongevityWindowDays,
		updatedAt, actor.Issuer, actor.Subject,
	)
	if err != nil {
		return webconsole.SavedLifecycleInputs{}, repositoryUnavailable(err)
	}

	return webconsole.SavedLifecycleInputs{
		DeviceID:                    deviceID,
		Saved:                       true,
		Inputs:                      update.Inputs,
		Action:                      update.Action,
		DeviceClass:                 update.DeviceClass,
		PartCategory:                update.PartCategory,
		GridRegion:                  update.GridRegion,
		HorizonMonths:               update.HorizonMonths,
		CurrentEnergyKWhPerYear:     update.CurrentEnergyKWhPerYear,
		ReplacementEnergyKWhPerYear: update.ReplacementEnergyKWhPerYear,
		TelemetryEvidenceID:         update.TelemetryEvidenceID,
		PredictionEvidenceID:        update.PredictionEvidenceID,
		DiagnosticEvidenceIDs:       nonNilStrings(update.DiagnosticEvidenceIDs),
		LongevityWindowDays:         update.LongevityWindowDays,
		UpdatedAt:                   &updatedAt,
		UpdatedBy:                   &actor,
	}, nil
}

// DeviceLifecycle loads saved lifecycle inputs, computes real recommendation,
// sustainability, and longevity outputs against PostgreSQL records, and
// runs live verification on linked audit manifests.
func (a *LifecycleConsoleAdapter) DeviceLifecycle(ctx context.Context, deviceID string, windowDays int, _ time.Time) (webconsole.DeviceLifecycleSnapshot, error) {
	if a == nil || a.repo == nil || a.repo.db == nil {
		return webconsole.DeviceLifecycleSnapshot{}, webconsole.ErrLifecycleStoreUnavailable
	}
	if !lifecycleOpaqueIDPattern.MatchString(deviceID) {
		return webconsole.DeviceLifecycleSnapshot{}, webconsole.ErrDeviceNotFound
	}

	var enrolledAt time.Time
	err := a.repo.db.QueryRowContext(ctx,
		`SELECT enrolled_at FROM device_enrollments WHERE deployment_id = $1 AND device_id = $2`,
		a.repo.deploymentID, deviceID,
	).Scan(&enrolledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return webconsole.DeviceLifecycleSnapshot{}, webconsole.ErrDeviceNotFound
	}
	if err != nil {
		return webconsole.DeviceLifecycleSnapshot{}, repositoryReadError(err)
	}

	saved, err := a.loadSavedInputs(ctx, deviceID)
	if err != nil {
		return webconsole.DeviceLifecycleSnapshot{}, err
	}
	effWindow := saved.LongevityWindowDays
	if effWindow <= 0 {
		effWindow = webconsole.DefaultLongevityWindowDays
	}
	if windowDays > 0 {
		effWindow = windowDays
	}

	availableEvidence, err := a.loadDeviceAuditEvidence(ctx, deviceID)
	if err != nil {
		return webconsole.DeviceLifecycleSnapshot{}, err
	}

	now := a.repo.now().UTC()
	names, err := a.repo.DeviceNames(ctx, []string{deviceID})
	if err != nil {
		return webconsole.DeviceLifecycleSnapshot{}, err
	}
	snap := webconsole.DeviceLifecycleSnapshot{
		DeviceID:          deviceID,
		DeviceName:        names[deviceID],
		EnrolledAt:        enrolledAt.UTC(),
		Saved:             saved,
		AvailableEvidence: availableEvidence,
	}

	// 1. Real Lifecycle Recommendation (LIF01).
	if saved.Saved && saved.Inputs.Currency != "" {
		recReq := contracts.LifecycleRecommendationRequestV1{
			SchemaVersion:         contracts.LifecycleRecommendationRequestV1Version,
			PolicyVersion:         contracts.LifecyclePolicyV1,
			BatchID:               "console:" + deviceID,
			DeviceID:              deviceID,
			Inputs:                saved.Inputs,
			TelemetryEvidenceID:   saved.TelemetryEvidenceID,
			PredictionEvidenceID:  saved.PredictionEvidenceID,
			DiagnosticEvidenceIDs: nonNilStrings(saved.DiagnosticEvidenceIDs),
		}
		rec, err := a.repo.RecommendLifecycle(ctx, recReq)
		if err != nil {
			snap.RecommendationErr = err.Error()
		} else {
			snap.Recommendation = &rec
		}
	} else {
		reasonCode := "cost_age_inputs_not_saved"
		if saved.Saved && saved.Inputs.Currency == "" {
			reasonCode = "currency_not_specified"
		}
		snap.Recommendation = &contracts.LifecycleRecommendationV1{
			SchemaVersion: contracts.LifecycleRecommendationV1Version,
			PolicyVersion: contracts.LifecyclePolicyV1,
			DeploymentID:  a.repo.deploymentID,
			DeviceID:      deviceID,
			GeneratedAt:   now,
			Recommendation: contracts.BatchRecommendationV2{
				BatchID:             "console:" + deviceID,
				AffectedDeviceCount: 1,
				Action:              "insufficient_evidence",
				Inputs:              saved.Inputs,
			},
			Rationale: []contracts.LifecycleRationaleV1{{Code: reasonCode}},
		}
	}

	// 2. Real Sustainability Assessment (LIF02).
	susAction := saved.Action
	if susAction == "" && snap.Recommendation != nil {
		switch snap.Recommendation.Recommendation.Action {
		case "retain", "repair", "upgrade", "replace":
			susAction = snap.Recommendation.Recommendation.Action
			saved.Action = susAction
			snap.Saved.Action = susAction
		}
	}
	if susAction != "" && saved.DeviceClass != "" && saved.GridRegion != "" {
		susReq := contracts.SustainabilityAssessmentRequestV1{
			SchemaVersion:               contracts.SustainabilityAssessmentRequestV1Version,
			MethodologyVersion:          contracts.SustainabilityMethodologyV1,
			DeviceID:                    deviceID,
			Action:                      susAction,
			DeviceClass:                 saved.DeviceClass,
			PartCategory:                saved.PartCategory,
			GridRegion:                  saved.GridRegion,
			HorizonMonths:               saved.HorizonMonths,
			CurrentEnergyKWhPerYear:     saved.CurrentEnergyKWhPerYear,
			ReplacementEnergyKWhPerYear: saved.ReplacementEnergyKWhPerYear,
		}
		sus, err := a.repo.AssessSustainability(ctx, a.factors, susReq)
		if err != nil {
			snap.SustainabilityErr = err.Error()
		} else {
			snap.Sustainability = &sus
		}
	} else {
		var reasons []string
		if a.factors == nil {
			reasons = append(reasons, "factor_set_unavailable")
		}
		if susAction == "" {
			reasons = append(reasons, "missing_scenario_action")
		}
		if saved.DeviceClass == "" {
			reasons = append(reasons, "missing_device_class")
		}
		if saved.GridRegion == "" {
			reasons = append(reasons, "missing_grid_region")
		}
		snap.Sustainability = &contracts.SustainabilityAssessmentV1{
			SchemaVersion:      contracts.SustainabilityAssessmentV1Version,
			MethodologyVersion: contracts.SustainabilityMethodologyV1,
			DeviceID:           deviceID,
			GeneratedAt:        now,
			Status:             "insufficient_evidence",
			Reasons:            reasons,
		}
	}

	// 3. Real Longevity Estimate (LIF03).
	lonReq := contracts.LongevityEstimateRequestV1{
		SchemaVersion:      contracts.LongevityEstimateRequestV1Version,
		MethodologyVersion: contracts.LongevityMethodologyV1,
		DeviceID:           deviceID,
		WindowStart:        now.Add(-time.Duration(effWindow) * 24 * time.Hour),
		WindowEnd:          now,
	}
	lon, err := a.repo.EstimateLongevity(ctx, lonReq)
	if err != nil {
		snap.LongevityErr = err.Error()
	} else {
		snap.Longevity = &lon
	}

	// 4. Linked Audit Manifests & Live Verification (AUD03).
	rows, err := a.repo.db.QueryContext(ctx, `
SELECT DISTINCT m.manifest_id, m.created_at
FROM audit_manifests m
JOIN audit_manifest_evidence e
  ON e.deployment_id = m.deployment_id AND e.manifest_id = m.manifest_id
WHERE m.deployment_id = $1 AND e.device_id = $2
ORDER BY m.created_at DESC, m.manifest_id DESC
LIMIT 50`, a.repo.deploymentID, deviceID)
	if err != nil {
		return webconsole.DeviceLifecycleSnapshot{}, repositoryReadError(err)
	}
	var manifestIDs []string
	for rows.Next() {
		var id string
		var createdAt time.Time
		if err := rows.Scan(&id, &createdAt); err != nil {
			rows.Close()
			return webconsole.DeviceLifecycleSnapshot{}, repositoryReadError(err)
		}
		manifestIDs = append(manifestIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return webconsole.DeviceLifecycleSnapshot{}, repositoryReadError(err)
	}
	rows.Close()

	for _, id := range manifestIDs {
		summary, err := a.summarizeManifest(ctx, id)
		if err != nil {
			return webconsole.DeviceLifecycleSnapshot{}, err
		}
		snap.Manifests = append(snap.Manifests, summary)
	}
	if history, rec, err := a.repo.peripheralLifecycle(ctx, deviceID); err == nil {
		snap.PeripheralHistory, snap.PeripheralRecommendations = history, rec
		if len(history) > 0 {
			latest := history[0]
			snap.PeripheralCondition = &latest
		}
	} else {
		snap.PeripheralConditionUnavailable = true
	}
	return snap, nil
}

// AuditManifests lists deployment audit manifests with live verification status.
func (a *LifecycleConsoleAdapter) AuditManifests(ctx context.Context, _ time.Time) ([]webconsole.AuditManifestSummary, error) {
	if a == nil || a.repo == nil || a.repo.db == nil {
		return nil, webconsole.ErrLifecycleStoreUnavailable
	}
	rows, err := a.repo.db.QueryContext(ctx, `
SELECT manifest_id
FROM audit_manifests
WHERE deployment_id = $1
ORDER BY created_at DESC, manifest_id DESC
LIMIT 100`, a.repo.deploymentID)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, repositoryReadError(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, repositoryReadError(err)
	}
	rows.Close()

	out := make([]webconsole.AuditManifestSummary, 0, len(ids))
	for _, id := range ids {
		summary, err := a.summarizeManifest(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, summary)
	}
	return out, nil
}

// AuditManifest loads one stored audit manifest and performs fresh live verification.
func (a *LifecycleConsoleAdapter) AuditManifest(ctx context.Context, manifestID string, _ time.Time) (webconsole.AuditManifestDetail, error) {
	if a == nil || a.repo == nil || a.repo.db == nil {
		return webconsole.AuditManifestDetail{}, webconsole.ErrLifecycleStoreUnavailable
	}
	if !lifecycleOpaqueIDPattern.MatchString(manifestID) {
		return webconsole.AuditManifestDetail{}, webconsole.ErrAuditManifestNotFound
	}
	record, err := a.repo.AuditManifest(ctx, manifestID)
	if err != nil {
		if errors.Is(err, ErrRepositoryNotFound) {
			return webconsole.AuditManifestDetail{}, webconsole.ErrAuditManifestNotFound
		}
		return webconsole.AuditManifestDetail{}, err
	}

	var verification contracts.AuditManifestVerificationV1
	var verifyErr string
	if len(a.auditPubKey) != ed25519.PublicKeySize {
		verifyErr = "audit verification public key is not configured on controller"
		verification = contracts.AuditManifestVerificationV1{
			SchemaVersion:  contracts.AuditManifestVerificationV1Version,
			DeploymentID:   a.repo.deploymentID,
			ManifestID:     manifestID,
			CommitmentID:   record.Commitment.CommitmentID,
			CheckedAt:      a.repo.now().UTC(),
			EvidenceStatus: "verification_unavailable",
			AnchorState:    "unverified",
			Scope:          "integrity_only",
			Truthfulness:   "not_established",
		}
	} else {
		verification, err = a.repo.VerifyAuditManifest(ctx, manifestID, a.auditPubKey)
		if err != nil {
			verifyErr = err.Error()
			verification = contracts.AuditManifestVerificationV1{
				SchemaVersion:  contracts.AuditManifestVerificationV1Version,
				DeploymentID:   a.repo.deploymentID,
				ManifestID:     manifestID,
				CommitmentID:   record.Commitment.CommitmentID,
				CheckedAt:      a.repo.now().UTC(),
				EvidenceStatus: "verification_error",
				AnchorState:    "unverified",
				Scope:          "integrity_only",
				Truthfulness:   "not_established",
			}
		}
	}
	anchorSummary := a.lookupAnchorSummary(ctx, record.Commitment.CommitmentID)
	if anchorSummary != "" && verification.AnchorState == "unverified" {
		verification.AnchorState = "recorded"
	}
	devIDs := make([]string, 0, len(record.Basis))
	for _, b := range record.Basis {
		devIDs = append(devIDs, b.DeviceID)
	}
	deviceNames, err := a.repo.DeviceNames(ctx, devIDs)
	if err != nil {
		return webconsole.AuditManifestDetail{}, err
	}
	return webconsole.AuditManifestDetail{
		Record:        record,
		DeviceNames:   deviceNames,
		Verification:  verification,
		VerifyError:   verifyErr,
		AnchorSummary: anchorSummary,
	}, nil
}

func (a *LifecycleConsoleAdapter) summarizeManifest(ctx context.Context, manifestID string) (webconsole.AuditManifestSummary, error) {
	detail, err := a.AuditManifest(ctx, manifestID, a.repo.now())
	if err != nil {
		return webconsole.AuditManifestSummary{}, err
	}
	seenDevs := make(map[string]struct{})
	var devIDs []string
	for _, b := range detail.Record.Basis {
		if _, ok := seenDevs[b.DeviceID]; !ok {
			seenDevs[b.DeviceID] = struct{}{}
			devIDs = append(devIDs, b.DeviceID)
		}
	}
	var expiresAt time.Time
	if exp, err := time.Parse(time.RFC3339, detail.Record.Manifest.ExpiresAt); err == nil {
		expiresAt = exp
	}
	return webconsole.AuditManifestSummary{
		ManifestID:    detail.Record.ManifestID,
		CommitmentID:  detail.Record.Commitment.CommitmentID,
		PolicyVersion: detail.Record.Manifest.PolicyVersion,
		CreatedAt:     detail.Record.CreatedAt,
		ExpiresAt:     expiresAt,
		DeviceIDs:     devIDs,
		DeviceNames:   detail.DeviceNames,
		EvidenceCount: len(detail.Record.Basis),
		Verification:  detail.Verification,
		VerifyError:   detail.VerifyError,
		AnchorSummary: detail.AnchorSummary,
	}, nil
}

func (a *LifecycleConsoleAdapter) lookupAnchorSummary(ctx context.Context, commitmentIDHex string) string {
	commitBytes, err := decodeSHA256Hex(commitmentIDHex)
	if err != nil {
		return ""
	}
	var adapterID, evClass string
	err = a.repo.db.QueryRowContext(ctx, `
SELECT adapter_id, evidence_class
FROM audit_anchor_requests
WHERE deployment_id = $1 AND commitment_id = $2
ORDER BY created_at DESC LIMIT 1`, a.repo.deploymentID, commitBytes).Scan(&adapterID, &evClass)
	if err != nil {
		return ""
	}
	return adapterID + " (" + evClass + ")"
}

func (a *LifecycleConsoleAdapter) loadSavedInputs(ctx context.Context, deviceID string) (webconsole.SavedLifecycleInputs, error) {
	var (
		currency, actionOpt, devClass, partCat, gridRegion *string
		age, repair, upgrade, replacement                  *float64
		horizon, curEnergy, repEnergy                      *float64
		telID, predID                                      *string
		diagRaw                                            []byte
		windowDays                                         int
		updatedAt                                          time.Time
		issuer, subject                                    string
	)
	err := a.repo.db.QueryRowContext(ctx, `
SELECT currency, age_months, repair_cost, upgrade_cost, replacement_cost,
       scenario_action, device_class, part_category, grid_region, horizon_months,
       current_energy_kwh_per_year, replacement_energy_kwh_per_year,
       telemetry_evidence_id, prediction_evidence_id, diagnostic_evidence_ids, longevity_window_days,
       updated_at, updated_by_issuer, updated_by_subject
FROM device_lifecycle_inputs
WHERE deployment_id = $1 AND device_id = $2`,
		a.repo.deploymentID, deviceID,
	).Scan(
		&currency, &age, &repair, &upgrade, &replacement,
		&actionOpt, &devClass, &partCat, &gridRegion, &horizon,
		&curEnergy, &repEnergy,
		&telID, &predID, &diagRaw, &windowDays,
		&updatedAt, &issuer, &subject,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return webconsole.SavedLifecycleInputs{
			DeviceID:            deviceID,
			LongevityWindowDays: webconsole.DefaultLongevityWindowDays,
		}, nil
	}
	if err != nil {
		return webconsole.SavedLifecycleInputs{}, repositoryReadError(err)
	}
	var diagIDs []string
	if len(diagRaw) > 0 {
		if err := json.Unmarshal(diagRaw, &diagIDs); err != nil {
			return webconsole.SavedLifecycleInputs{}, repositoryReadError(err)
		}
	}
	var curStr, actStr, clsStr, regStr string
	if currency != nil {
		curStr = *currency
	}
	if actionOpt != nil {
		actStr = *actionOpt
	}
	if devClass != nil {
		clsStr = *devClass
	}
	if gridRegion != nil {
		regStr = *gridRegion
	}
	ts := updatedAt.UTC()
	return webconsole.SavedLifecycleInputs{
		DeviceID: deviceID,
		Saved:    true,
		Inputs: contracts.CostAgeInputsV2{
			Currency:             curStr,
			AgeMonths:            age,
			RepairCostMajor:      repair,
			UpgradeCostMajor:     upgrade,
			ReplacementCostMajor: replacement,
		},
		Action:                      actStr,
		DeviceClass:                 clsStr,
		PartCategory:                partCat,
		GridRegion:                  regStr,
		HorizonMonths:               horizon,
		CurrentEnergyKWhPerYear:     curEnergy,
		ReplacementEnergyKWhPerYear: repEnergy,
		TelemetryEvidenceID:         telID,
		PredictionEvidenceID:        predID,
		DiagnosticEvidenceIDs:       diagIDs,
		LongevityWindowDays:         windowDays,
		UpdatedAt:                   &ts,
		UpdatedBy:                   &contracts.ModelActorV1{Issuer: issuer, Subject: subject},
	}, nil
}

func (a *LifecycleConsoleAdapter) loadDeviceAuditEvidence(ctx context.Context, deviceID string) ([]contracts.AuditEvidenceV1, error) {
	rows, err := a.repo.db.QueryContext(ctx, `
SELECT evidence_id, kind, schema_version, source_ref, sha256, octet_length(content), stored_at, retention_expires_at, actor_issuer, actor_subject
FROM audit_evidence
WHERE deployment_id = $1 AND device_id = $2
ORDER BY stored_at DESC, evidence_id ASC
LIMIT 100`, a.repo.deploymentID, deviceID)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()

	var out []contracts.AuditEvidenceV1
	for rows.Next() {
		var (
			id, kind, schemaVer, sourceRef, issuer, subject string
			shaBytes                                        []byte
			sizeBytes                                       uint32
			storedAt, retAt                                 time.Time
		)
		if err := rows.Scan(&id, &kind, &schemaVer, &sourceRef, &shaBytes, &sizeBytes, &storedAt, &retAt, &issuer, &subject); err != nil {
			return nil, repositoryReadError(err)
		}
		out = append(out, contracts.AuditEvidenceV1{
			SchemaVersion:         contracts.AuditEvidenceV1Version,
			DeploymentID:          a.repo.deploymentID,
			EvidenceID:            id,
			Kind:                  contracts.AuditEvidenceKindV1(kind),
			EvidenceSchemaVersion: schemaVer,
			DeviceID:              deviceID,
			SourceReference:       sourceRef,
			SHA256:                fmt.Sprintf("%x", shaBytes),
			SizeBytes:             sizeBytes,
			StoredAt:              storedAt.UTC(),
			RetentionExpiresAt:    retAt.UTC(),
			StoredBy:              contracts.ModelActorV1{Issuer: issuer, Subject: subject},
		})
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	return out, nil
}

func (a *LifecycleConsoleAdapter) verifyDeviceEvidenceBinding(ctx context.Context, deviceID string, expectedKind contracts.AuditEvidenceKindV1, evidenceID *string) error {
	if evidenceID == nil || *evidenceID == "" {
		return nil
	}
	meta, _, err := a.repo.AuditEvidenceContent(ctx, *evidenceID, deviceID)
	if err != nil {
		switch {
		case errors.Is(err, contracts.AuditEvidenceRejectionWrongScope):
			return fmt.Errorf("%w: audit evidence %q is outside this device scope", webconsole.ErrLifecycleEvidenceMissing, *evidenceID)
		case errors.Is(err, contracts.AuditEvidenceRejectionNotFound):
			return fmt.Errorf("%w: audit evidence %q was not found", webconsole.ErrLifecycleEvidenceMissing, *evidenceID)
		case errors.Is(err, contracts.AuditEvidenceRejectionExpired):
			return fmt.Errorf("%w: audit evidence %q retention has ended", webconsole.ErrLifecycleEvidenceMissing, *evidenceID)
		case errors.Is(err, contracts.AuditEvidenceRejectionUnavailable):
			return fmt.Errorf("%w: audit evidence %q failed integrity verification", webconsole.ErrLifecycleEvidenceMissing, *evidenceID)
		default:
			return err
		}
	}
	if meta.Kind != expectedKind {
		return fmt.Errorf("%w: audit evidence %q is incompatible with %s", webconsole.ErrLifecycleEvidenceMissing, *evidenceID, expectedKind)
	}
	return nil
}

func validateLifecycleUpdate(update webconsole.LifecycleInputUpdate) error {
	if update.Inputs.Currency != "" && !lifecycleCurrencyPattern.MatchString(update.Inputs.Currency) {
		return fmt.Errorf("%w: currency must be a 3-letter uppercase code", webconsole.ErrLifecycleValidation)
	}
	hasCost := update.Inputs.RepairCostMajor != nil || update.Inputs.UpgradeCostMajor != nil || update.Inputs.ReplacementCostMajor != nil
	if hasCost && update.Inputs.Currency == "" {
		return fmt.Errorf("%w: currency is required with cost inputs", webconsole.ErrLifecycleValidation)
	}
	for _, pair := range []struct {
		name string
		val  *float64
		pos  bool
	}{
		{"age_months", update.Inputs.AgeMonths, false},
		{"repair_cost_major", update.Inputs.RepairCostMajor, false},
		{"upgrade_cost_major", update.Inputs.UpgradeCostMajor, false},
		{"replacement_cost_major", update.Inputs.ReplacementCostMajor, false},
		{"horizon_months", update.HorizonMonths, true},
		{"current_energy_kwh_per_year", update.CurrentEnergyKWhPerYear, false},
		{"replacement_energy_kwh_per_year", update.ReplacementEnergyKWhPerYear, false},
	} {
		if pair.val == nil {
			continue
		}
		if math.IsNaN(*pair.val) || math.IsInf(*pair.val, 0) || (!pair.pos && *pair.val < 0) || (pair.pos && *pair.val <= 0) {
			return fmt.Errorf("%w: %s is out of range", webconsole.ErrLifecycleValidation, pair.name)
		}
	}
	if update.LongevityWindowDays < 1 || update.LongevityWindowDays > webconsole.MaxLongevityWindowDays {
		return fmt.Errorf("%w: longevity_window_days out of range", webconsole.ErrLifecycleValidation)
	}
	if len(update.DiagnosticEvidenceIDs) > contracts.LifecycleRecommendationMaxDiagnosticsV1 {
		return fmt.Errorf("%w: too many diagnostic_evidence_ids", webconsole.ErrLifecycleValidation)
	}
	return nil
}

// ReplacementBudgetDevice obtains only the saved lifecycle inputs, the
// deterministic recommendation and its stable rationale or refusal codes.
// It avoids unrelated manifest, chain, and longevity work when an
// administrator is pricing a cohort.
func (a *LifecycleConsoleAdapter) ReplacementBudgetDevice(ctx context.Context, deviceID string) (webconsole.SavedLifecycleInputs, string, []string, error) {
	if a == nil || a.repo == nil || a.repo.db == nil {
		return webconsole.SavedLifecycleInputs{}, "", nil, webconsole.ErrLifecycleStoreUnavailable
	}
	saved, err := a.loadSavedInputs(ctx, deviceID)
	if err != nil {
		return saved, "", nil, err
	}
	if !saved.Saved || saved.Inputs.Currency == "" {
		return saved, "insufficient_evidence", []string{contracts.RationaleCostAgeMissing}, nil
	}
	rec, err := a.repo.RecommendLifecycle(ctx, contracts.LifecycleRecommendationRequestV1{
		SchemaVersion: contracts.LifecycleRecommendationRequestV1Version,
		PolicyVersion: contracts.LifecyclePolicyV1,
		BatchID:       "console:" + deviceID, DeviceID: deviceID, Inputs: saved.Inputs,
		TelemetryEvidenceID: saved.TelemetryEvidenceID, PredictionEvidenceID: saved.PredictionEvidenceID,
		DiagnosticEvidenceIDs: nonNilStrings(saved.DiagnosticEvidenceIDs),
	})
	if err != nil {
		if code, ok := unresolvedBudgetEvidence(err); ok {
			return saved, "insufficient_evidence", []string{code}, nil
		}
		return saved, "", nil, err
	}
	reasons := make([]string, 0, len(rec.Rationale))
	for _, reason := range rec.Rationale {
		reasons = append(reasons, reason.Code)
	}
	return saved, rec.Recommendation.Action, reasons, nil
}

// unresolvedBudgetEvidence returns the stable refusal code when a device's
// saved evidence cannot support a recommendation today.
func unresolvedBudgetEvidence(err error) (string, bool) {
	var rejection contracts.LifecycleRecommendationRejection
	if errors.As(err, &rejection) {
		return string(rejection), true
	}
	for _, code := range []contracts.AuditEvidenceRejection{
		contracts.AuditEvidenceRejectionExpired, contracts.AuditEvidenceRejectionNotFound,
		contracts.AuditEvidenceRejectionSourceNotFound, contracts.AuditEvidenceRejectionWrongScope,
	} {
		if errors.Is(err, code) {
			return string(code), true
		}
	}
	return "", false
}
