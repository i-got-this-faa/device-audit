package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

var evaluationSHA256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// EvaluationReportStore loads the raw evaluation report bytes identified by
// SHA-256 digest. Callers verify the digest and ML05 gates after loading.
type EvaluationReportStore interface {
	EvaluationReport(ctx context.Context, evaluationSHA256 string) ([]byte, error)
}

// EvaluationReportFunc adapts a lookup function to EvaluationReportStore.
type EvaluationReportFunc func(ctx context.Context, evaluationSHA256 string) ([]byte, error)

func (f EvaluationReportFunc) EvaluationReport(ctx context.Context, evaluationSHA256 string) ([]byte, error) {
	if f == nil {
		return nil, errors.New("evaluation report lookup is unavailable")
	}
	return f(ctx, evaluationSHA256)
}

// EvaluationReportDir reads SHA-256-named JSON evaluation reports
// (<sha256>.json) inside one directory, rejecting path traversal and symlinks
// escaping the directory.
type EvaluationReportDir string

func (d EvaluationReportDir) EvaluationReport(_ context.Context, evaluationSHA256 string) ([]byte, error) {
	if d == "" || !evaluationSHA256Pattern.MatchString(evaluationSHA256) {
		return nil, errors.New("valid evaluation directory and SHA-256 digest are required")
	}
	root, err := os.OpenRoot(string(d))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(evaluationSHA256+".json", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > health.MaxEvaluationReportBytes {
		return nil, errors.New("evaluation report must be a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, health.MaxEvaluationReportBytes+1))
	if err != nil || len(data) > health.MaxEvaluationReportBytes {
		return nil, errors.New("evaluation report exceeds size bound")
	}
	return data, nil
}

// HealthConfig supplies the trust root and evaluation report store required to
// load and verify the active model from the controller registry.
type HealthConfig struct {
	PublisherKey      ed25519.PublicKey
	EvaluationReports EvaluationReportStore
	// MaxEvidenceAge bounds latest telemetry freshness; zero uses health.MaxEvidenceAge (1h).
	MaxEvidenceAge time.Duration
}

// DeviceEvidenceSummary describes the latest persisted sample at or before AsOf.
type DeviceEvidenceSummary struct {
	Sequence               uint64
	CollectedAt            time.Time
	ReceivedAt             time.Time
	PayloadSHA256          string
	RequestSHA256          string
	Source                 string
	TelemetrySchemaVersion string
}

// DeviceHealth is the controller's attributable health evaluation for one
// enrolled device at AsOf, uniting the evaluated active model, CT03 features,
// ML10 fault history comparison, and latest telemetry evidence.
type DeviceHealth struct {
	DeploymentID string
	DeviceID     string
	AsOf         time.Time
	RevokedAt    *time.Time
	LatestSample *DeviceEvidenceSummary
	Features     DeviceFeatures
	FaultHistory DeviceFaultHistory
	Model        *contracts.ModelReferenceV2
	ModelStatus  string
	ModelError   string
	Assessment   health.Assessment
}

// EvaluateDeviceHealth loads the active evaluated compatible model from the
// durable registry, extracts CT03 features and compares ML10 fault history from
// persisted evidence up to asOf inside one repeatable-read database snapshot,
// and assigns evidence-backed health under health-rules.v1.
//
// Unknown devices return ErrRepositoryNotFound and invalid queries return
// ErrDeviceStateInvalid. Drive counters come from each day's latest sample
// that reports a hard disk or NVMe drive in its condition.v1 block, one vector
// per drive. The active HDD model scores the first hard disk. A device without
// one (an NVMe-only laptop, or a sample without condition) has an incomplete
// HDD vector, so a ready model yields unknown (insufficient_evidence) rather
// than inventing a numerical failure risk.
func (s *PostgresRepository) EvaluateDeviceHealth(ctx context.Context, cfg HealthConfig, deviceID string, asOf time.Time) (DeviceHealth, error) {
	return s.evaluateDeviceHealth(ctx, cfg, deviceID, asOf, nil)
}

func (s *PostgresRepository) evaluateDeviceHealth(ctx context.Context, cfg HealthConfig, deviceID string, asOf time.Time, readDrives func(evidenceRef) []health.DriveObservation) (DeviceHealth, error) {
	if !repositoryIDPattern.MatchString(deviceID) || asOf.IsZero() || cfg.MaxEvidenceAge < 0 {
		return DeviceHealth{}, ErrDeviceStateInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return DeviceHealth{}, repositoryUnavailable(err)
	}
	defer tx.Rollback()
	return s.evaluateDeviceHealthTx(ctx, tx, cfg, deviceID, asOf, readDrives)
}

func (s *PostgresRepository) evaluateDeviceHealthTx(ctx context.Context, q dbQueryer, cfg HealthConfig, deviceID string, asOf time.Time, readDrives func(evidenceRef) []health.DriveObservation) (DeviceHealth, error) {
	if !repositoryIDPattern.MatchString(deviceID) || asOf.IsZero() || cfg.MaxEvidenceAge < 0 {
		return DeviceHealth{}, ErrDeviceStateInvalid
	}
	asOf = asOf.UTC()
	to := asOf.Truncate(time.Microsecond).Add(time.Microsecond)

	var revokedAt sql.NullTime
	if err := q.QueryRowContext(ctx, `SELECT revoked_at FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2`,
		s.deploymentID, deviceID).Scan(&revokedAt); err != nil {
		return DeviceHealth{}, repositoryReadError(err)
	}
	out := DeviceHealth{
		DeploymentID: s.deploymentID,
		DeviceID:     deviceID,
		AsOf:         asOf,
	}
	if revokedAt.Valid {
		revoked := revokedAt.Time.UTC()
		out.RevokedAt = &revoked
	}

	latest, latestTelemetry, err := s.latestDeviceEvidence(ctx, q, deviceID, to)
	if err != nil {
		return DeviceHealth{}, err
	}
	out.LatestSample = latest

	var condition *health.ConditionAssessment
	if latest != nil && latestTelemetry != nil {
		cond, err := s.deviceConditionAssessment(ctx, q, deviceID, asOf, to, latestTelemetry)
		if err != nil {
			return DeviceHealth{}, err
		}
		condition = &cond
	}

	driveModels, modelFailures, modelStatus, modelErrCode, modelErr := s.loadActiveEvaluatedModels(ctx, q, cfg)
	if modelErr != nil && (errors.Is(modelErr, ErrRepositoryUnavailable) || ctx.Err() != nil) {
		return DeviceHealth{}, modelErr
	}
	out.ModelStatus = modelStatus
	out.ModelError = modelErrCode

	if readDrives == nil {
		if readDrives, err = s.payloadDriveReader(ctx, q, deviceID, asOf); err != nil {
			return DeviceHealth{}, err
		}
	}
	features, err := buildDeviceFeatures(ctx, txFeatureEvidence{repo: s, q: q}, deviceID, asOf, readDrives)
	if err != nil {
		return DeviceHealth{}, err
	}
	out.Features = features

	// Never swallow a corrupt or verification-failing active model for a feature
	// version present on this device even if another feature version loaded.
	if len(modelFailures) > 0 && modelErr == nil {
		for _, df := range features.Drives {
			if failure, failed := modelFailures[df.Vector.FeatureVersion]; failed {
				driveModels = nil
				modelErr = failure.err
				out.ModelStatus = "unavailable"
				out.ModelError = failure.code
				break
			}
		}
	}

	faultHistory, err := s.deviceFaultHistory(ctx, q, deviceID, asOf)
	if err != nil {
		return DeviceHealth{}, err
	}
	out.FaultHistory = faultHistory

	var summary *health.EvidenceSummary
	if latest != nil {
		summary = &health.EvidenceSummary{
			Sequence:               latest.Sequence,
			CollectedAt:            latest.CollectedAt,
			PayloadSHA256:          latest.PayloadSHA256,
			TelemetrySchemaVersion: latest.TelemetrySchemaVersion,
		}
	}
	assessment, err := health.AssessHealth(health.AssessmentInput{
		DeviceID:       deviceID,
		AsOf:           asOf,
		MaxEvidenceAge: cfg.MaxEvidenceAge,
		DriveModels:    driveModels,
		ModelFailure:   modelErr,
		LatestEvidence: summary,
		Features:       &features.Vector,
		DriveFeatures:  features.Drives,
		FaultHistory:   &faultHistory.History,
		Condition:      condition,
	})
	if err != nil {
		return DeviceHealth{}, err
	}
	// When a per-drive model scored the device (e.g. NVMe or multi-drive HDD),
	// bind out.Features.Vector to the primary scored drive's vector so persisted
	// prediction history records the exact feature_version and complete vector.
	if len(assessment.DrivePredictions) > 0 && assessment.Features != nil {
		for _, df := range features.Drives {
			if df.Vector.FeatureVersion == assessment.Features.FeatureVersion &&
				df.Vector.Status == contracts.FeatureStatusComplete &&
				df.Drive == assessment.DrivePredictions[0].Drive {
				out.Features.Vector = df.Vector
				break
			}
		}
	}
	out.Assessment = assessment
	out.Model = assessment.Model
	if assessment.RuleReason == "model_inference_failed" && out.ModelStatus == "ready" {
		out.ModelStatus = "unavailable"
		out.ModelError = "model_inference_failed"
	}
	return out, nil
}

const conditionOperationalWindow = 24 * time.Hour

func (s *PostgresRepository) latestDeviceEvidence(ctx context.Context, q dbQueryer, deviceID string, to time.Time) (*DeviceEvidenceSummary, *contracts.TelemetryV2, error) {
	var seq uint64
	var payload, reqDigest []byte
	var collectedAt, receivedAt time.Time
	err := q.QueryRowContext(ctx, `SELECT sequence, payload_bytes, request_sha256, collected_at, received_at
		FROM device_evidence
		WHERE deployment_id=$1 AND device_id=$2 AND collected_at < $3
		ORDER BY collected_at DESC, sequence DESC
		LIMIT 1`, s.deploymentID, deviceID, to).
		Scan(&seq, &payload, &reqDigest, &collectedAt, &receivedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, repositoryUnavailable(err)
	}
	var telemetry contracts.TelemetryV2
	if err := json.Unmarshal(payload, &telemetry); err != nil ||
		telemetry.SchemaVersion != contracts.TelemetryV2Version ||
		telemetry.DeviceID != deviceID {
		return nil, nil, repositoryUnavailable(fmt.Errorf("stored sample %d: invalid telemetry payload", seq))
	}
	sum := sha256.Sum256(payload)
	return &DeviceEvidenceSummary{
		Sequence:               seq,
		CollectedAt:            collectedAt.UTC(),
		ReceivedAt:             receivedAt.UTC(),
		PayloadSHA256:          hex.EncodeToString(sum[:]),
		RequestSHA256:          hex.EncodeToString(reqDigest),
		Source:                 telemetry.Source,
		TelemetrySchemaVersion: telemetry.SchemaVersion,
	}, &telemetry, nil
}

// DeviceConditionAssessment evaluates condition-rules.v1 for one enrolled
// device at asOf using the exact same 24h operational and storage-delta query
// used by EvaluateDeviceHealth.
func (s *PostgresRepository) DeviceConditionAssessment(ctx context.Context, deviceID string, asOf time.Time) (health.ConditionAssessment, error) {
	if !repositoryIDPattern.MatchString(deviceID) || asOf.IsZero() {
		return health.ConditionAssessment{}, ErrDeviceStateInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return health.ConditionAssessment{}, repositoryUnavailable(err)
	}
	defer tx.Rollback()

	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT true FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2`,
		s.deploymentID, deviceID).Scan(&exists); err != nil {
		return health.ConditionAssessment{}, repositoryReadError(err)
	}
	asOf = asOf.UTC()
	to := asOf.Truncate(time.Microsecond).Add(time.Microsecond)
	latest, latestTelemetry, err := s.latestDeviceEvidence(ctx, tx, deviceID, to)
	if err != nil {
		return health.ConditionAssessment{}, err
	}
	if latest == nil || latestTelemetry == nil {
		return health.AssessCondition(health.ConditionInput{}), nil
	}
	return s.deviceConditionAssessment(ctx, tx, deviceID, asOf, to, latestTelemetry)
}

func (s *PostgresRepository) deviceConditionAssessment(ctx context.Context, q dbQueryer, deviceID string, asOf, to time.Time, latest *contracts.TelemetryV2) (health.ConditionAssessment, error) {
	from := asOf.Add(-conditionOperationalWindow)
	rows, err := q.QueryContext(ctx, `SELECT payload_bytes
		FROM (
			SELECT collected_at, sequence, payload_bytes
			FROM device_evidence
			WHERE deployment_id=$1 AND device_id=$2 AND collected_at >= $3 AND collected_at < $4
			ORDER BY collected_at DESC, sequence DESC
			LIMIT 2048
		) recent
		ORDER BY collected_at ASC, sequence ASC`, s.deploymentID, deviceID, from, to)
	if err != nil {
		return health.ConditionAssessment{}, repositoryUnavailable(err)
	}
	defer rows.Close()

	var metrics []contracts.MetricsV2
	var conditions []*contracts.ConditionV1
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return health.ConditionAssessment{}, repositoryUnavailable(err)
		}
		var sample contracts.TelemetryV2
		if err := json.Unmarshal(payload, &sample); err != nil {
			return health.ConditionAssessment{}, repositoryUnavailable(fmt.Errorf("condition window payload: %w", err))
		}
		metrics = append(metrics, sample.Metrics)
		if sample.Condition != nil {
			conditions = append(conditions, sample.Condition)
		}
	}
	if err := rows.Err(); err != nil {
		return health.ConditionAssessment{}, repositoryUnavailable(err)
	}
	op := health.OperationalSummaryFrom(conditionOperationalWindow, metrics)
	deltas := health.StorageDeltasFrom(conditions)
	return health.AssessCondition(health.ConditionInput{
		Latest:       latest.Condition,
		Operational:  &op,
		StorageDelta: deltas,
	}), nil
}

type modelLoadFailure struct {
	code string
	err  error
}

func (s *PostgresRepository) loadActiveEvaluatedModels(ctx context.Context, q dbQueryer, cfg HealthConfig) (map[string]*health.EvaluatedModel, map[string]modelLoadFailure, string, string, error) {
	refsByVersion, err := s.activeModelReferencesByFeatureVersion(ctx, q)
	if err != nil {
		return nil, nil, "unavailable", "registry_unavailable", err
	}
	if len(refsByVersion) == 0 {
		return nil, nil, "unavailable", "no_active_model", errors.New("no active model configured")
	}
	models := make(map[string]*health.EvaluatedModel, len(refsByVersion))
	failures := map[string]modelLoadFailure{}
	var firstCode string
	var firstErr error
	for _, fv := range slices.Sorted(maps.Keys(refsByVersion)) {
		ref := refsByVersion[fv]
		model, _, code, loadErr := s.loadEvaluatedModelReference(ctx, q, cfg, fv, ref)
		if loadErr != nil {
			if errors.Is(loadErr, ErrRepositoryUnavailable) || ctx.Err() != nil {
				return nil, nil, "unavailable", code, loadErr
			}
			failures[fv] = modelLoadFailure{code: code, err: loadErr}
			if firstErr == nil {
				firstCode, firstErr = code, loadErr
			}
			continue
		}
		models[fv] = model
	}
	if len(models) == 0 {
		return nil, failures, "unavailable", firstCode, firstErr
	}
	return models, failures, "ready", "", nil
}

func (s *PostgresRepository) loadEvaluatedModelReference(ctx context.Context, q dbQueryer, cfg HealthConfig, expectedFeatureVersion string, ref contracts.ModelReferenceV1) (*health.EvaluatedModel, string, string, error) {
	record, err := s.modelArtifact(ctx, q, ref.ModelVersion)
	if err != nil {
		if errors.Is(err, ErrRepositoryNotFound) {
			return nil, "unavailable", "active_model_not_found", err
		}
		return nil, "unavailable", "registry_unavailable", err
	}
	if record.Approval == nil {
		return nil, "unavailable", "not_approved", contracts.ModelRejectionNotApproved
	}
	if record.Manifest.ArtifactSHA256 != ref.ArtifactSHA256 {
		return nil, "unavailable", "reference_mismatch", contracts.ModelRejectionReferenceMismatch
	}
	if expectedFeatureVersion != "" && record.Manifest.FeatureVersion != expectedFeatureVersion {
		return nil, "unavailable", "feature_version_mismatch", contracts.ErrUnsupportedFeatureVersion
	}
	policy, policyOK := health.EvaluationPolicyForFeatureVersion(record.Manifest.FeatureVersion)
	if !policyOK || record.Approval.PolicyVersion != policy.PolicyVersion {
		return nil, "unavailable", "unsupported_policy_version", health.ErrEvaluationRejected
	}
	manifest, artifact, err := s.modelArtifactBytes(ctx, q, ref.ModelVersion)
	if err != nil {
		if errors.Is(err, ErrModelArtifactCorrupt) {
			return nil, "unavailable", "stored_artifact_corrupt", err
		}
		if errors.Is(err, ErrRepositoryNotFound) {
			return nil, "unavailable", "active_model_not_found", err
		}
		return nil, "unavailable", "registry_unavailable", err
	}
	if cfg.EvaluationReports == nil {
		return nil, "unavailable", "evaluation_store_unconfigured", health.ErrEvaluationRejected
	}
	evalReport, err := cfg.EvaluationReports.EvaluationReport(ctx, record.Approval.EvaluationSHA256)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "unavailable", "evaluation_unavailable", ctx.Err()
		}
		return nil, "unavailable", "evaluation_report_unavailable", fmt.Errorf("%w: %w", health.ErrEvaluationRejected, err)
	}
	model, err := health.LoadControllerModel(manifest, artifact, cfg.PublisherKey, evalReport, record.Approval.EvaluationSHA256)
	if err != nil {
		var rejection contracts.ModelRejection
		switch {
		case errors.As(err, &rejection):
			return nil, "unavailable", string(rejection), err
		case errors.Is(err, health.ErrEvaluationRejected):
			return nil, "unavailable", "evaluation_rejected", err
		default:
			return nil, "unavailable", "model_artifact_invalid", err
		}
	}
	return model, "ready", "", nil
}
