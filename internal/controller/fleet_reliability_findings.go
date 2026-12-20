package controller

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

// Store typed component IDs with findings so the inventory join cannot bind a
// disk reading to an unrelated component that happens to reuse an identifier.
type reliabilityComponentFindings map[string]map[string]lifecycle.ReliabilityDayEvidence // kind, ID, layer

type reliabilityFindings struct {
	device     lifecycle.ReliabilityDayEvidence
	components reliabilityComponentFindings
	wear       map[string]float64
}

// addReliabilityFinding records a finding whose layer is its cause.
func addReliabilityFinding(e lifecycle.ReliabilityDayEvidence, layer contracts.ReliabilityLayer, issue bool, mode string) {
	lifecycle.AddReliabilityFinding(e, layer, issue, mode, "")
}

func (f reliabilityFindings) component(kind, id string) lifecycle.ReliabilityDayEvidence {
	if f.components[kind] == nil {
		f.components[kind] = make(map[string]lifecycle.ReliabilityDayEvidence)
	}
	if f.components[kind][id] == nil {
		f.components[kind][id] = make(lifecycle.ReliabilityDayEvidence)
	}
	return f.components[kind][id]
}

func (s *PostgresRepository) rebuildReliabilityDay(ctx context.Context, tx *sql.Tx, day time.Time, device string) error {
	findings := reliabilityFindings{device: make(lifecycle.ReliabilityDayEvidence), components: make(reliabilityComponentFindings),
		wear: map[string]float64{}}
	end := day.AddDate(0, 0, 1)
	observed, err := s.reliabilityTelemetry(ctx, tx, device, day, end, &findings)
	if err != nil {
		return err
	}
	if err := s.reliabilityPredictions(ctx, tx, device, day, end, findings.device); err != nil {
		return err
	}
	if err := s.reliabilityDiagnostics(ctx, tx, device, day, end, findings); err != nil {
		return err
	}
	if !observed && len(findings.device) == 0 {
		_, err := tx.ExecContext(ctx, `DELETE FROM fleet_reliability_days WHERE deployment_id=$1 AND day=$2::date AND device_id=$3`,
			s.deploymentID, day.Format(time.DateOnly), device)
		if err != nil {
			return repositoryUnavailable(err)
		}
		return nil
	}
	deviceJSON, err := json.Marshal(findings.device)
	if err != nil {
		return err
	}
	componentJSON, err := json.Marshal(findings.components)
	if err != nil {
		return err
	}
	wearJSON, err := json.Marshal(findings.wear)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO fleet_reliability_days
		(deployment_id, day, device_id, telemetry_observed, device_findings, component_findings, wear_readings)
		VALUES ($1, $2::date, $3, $4, $5, $6, $7)
		ON CONFLICT (deployment_id, day, device_id) DO UPDATE SET telemetry_observed=EXCLUDED.telemetry_observed,
		device_findings=EXCLUDED.device_findings, component_findings=EXCLUDED.component_findings, wear_readings=EXCLUDED.wear_readings`,
		s.deploymentID, day.Format(time.DateOnly), device, observed, deviceJSON, componentJSON, wearJSON)
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

func (s *PostgresRepository) reliabilityTelemetry(ctx context.Context, tx *sql.Tx, device string, day, end time.Time, findings *reliabilityFindings) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT collected_at, payload_bytes FROM device_evidence
		WHERE deployment_id=$1 AND device_id=$2 AND collected_at >= $3 AND collected_at < $4
		ORDER BY collected_at, sequence`, s.deploymentID, device, day, end)
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	defer rows.Close()
	var metrics []contracts.MetricsV2
	var conditions, endpointConditions []*contracts.ConditionV1
	structuredFaults := false
	for rows.Next() {
		var collectedAt time.Time
		var payload []byte
		if err := rows.Scan(&collectedAt, &payload); err != nil {
			return false, repositoryUnavailable(err)
		}
		var sample contracts.TelemetryV2
		if err := json.Unmarshal(payload, &sample); err != nil {
			return false, repositoryUnavailable(fmt.Errorf("decode fleet reliability telemetry: %w", err))
		}
		if err := sample.Validate(); err != nil {
			return false, repositoryUnavailable(fmt.Errorf("validate fleet reliability telemetry: %w", err))
		}
		if sample.DeviceID != device || !sample.CollectedAt.Truncate(time.Microsecond).Equal(collectedAt) {
			return false, repositoryUnavailable(errReliabilitySourceScope)
		}
		metrics = append(metrics, sample.Metrics)
		structuredFaults = structuredFaults || len(sample.ErrorSummaries) != 0
		if sample.Condition != nil {
			conditions = append(conditions, sample.Condition)
			if sample.Source == "endpoint" {
				endpointConditions = append(endpointConditions, sample.Condition)
			}
			findings.addCondition(health.AssessCondition(health.ConditionInput{Latest: sample.Condition}), true)
		}
	}
	if err := rows.Err(); err != nil {
		return false, repositoryUnavailable(err)
	}
	if len(metrics) == 0 {
		return false, nil
	}
	if len(conditions) != 0 {
		assessment := dayConditionAssessment(conditions)
		findings.addCondition(assessment, true)
		// Wear trends plan part replacements, so only the endpoint's own
		// readings count; fixture samples never reach a projection.
		if len(endpointConditions) == len(conditions) {
			findings.wear = lifecycle.ReliabilityWearReadings(assessment)
		} else if len(endpointConditions) != 0 {
			findings.wear = lifecycle.ReliabilityWearReadings(dayConditionAssessment(endpointConditions))
		}
	}
	operational := health.OperationalSummaryFrom(24*time.Hour, metrics)
	findings.addCondition(health.AssessCondition(health.ConditionInput{Operational: &operational}), false)
	if structuredFaults {
		history, err := s.deviceFaultHistory(ctx, tx, device, end.Add(-time.Microsecond))
		if err != nil {
			return false, err
		}
		addReliabilityFaultHistory(findings.device, day, history.History)
	}
	return true, nil
}

// withLastStorageReadings returns the day's final condition plus the last
// reading of each drive that has a counter delta but is absent from it.
// AssessCondition visits only drives in Latest, so a drive removed before the
// final sample would otherwise lose its delta-based findings for the day.
func withLastStorageReadings(conditions []*contracts.ConditionV1, deltas map[string]health.StorageCounterDelta) *contracts.ConditionV1 {
	final := conditions[len(conditions)-1]
	missing := make(map[string]bool)
	for id := range deltas {
		if !slices.ContainsFunc(final.Storage, func(s contracts.StorageConditionV1) bool { return s.ID == id }) {
			missing[id] = true
		}
	}
	if len(missing) == 0 {
		return final
	}
	latest := *final
	latest.Storage = slices.Clone(final.Storage)
	for i := len(conditions) - 2; i >= 0 && len(missing) != 0; i-- {
		for _, drive := range conditions[i].Storage {
			if missing[drive.ID] {
				latest.Storage = append(latest.Storage, drive)
				delete(missing, drive.ID)
			}
		}
	}
	return &latest
}

// dayConditionAssessment assesses one day's condition blocks: the last
// reading of each signal, with storage deltas across the day.
func dayConditionAssessment(conditions []*contracts.ConditionV1) health.ConditionAssessment {
	input := health.ConditionInput{StorageDelta: health.StorageDeltasFrom(conditions)}
	input.Latest = withLastStorageReadings(conditions, input.StorageDelta)
	return health.AssessCondition(input)
}

var errReliabilitySourceScope = errors.New("fleet reliability source scope or timestamp mismatch")

func (f reliabilityFindings) addCondition(assessment health.ConditionAssessment, componentScoped bool) {
	for _, finding := range assessment.Findings {
		layer, issue, mode, ok := lifecycle.ReliabilityConditionFinding(finding)
		if !ok {
			continue
		}
		lifecycle.AddReliabilityFinding(f.device, layer, issue, mode, finding.Signal)
		if componentScoped {
			lifecycle.AddReliabilityFinding(f.component(finding.Kind, finding.Component), layer, issue, finding.Kind, finding.Signal)
		}
	}
}

func addReliabilityFaultHistory(e lifecycle.ReliabilityDayEvidence, day time.Time, history health.FaultHistory) {
	for _, fault := range history.Faults {
		if fault.Type == FaultTypeUnclassified || !slices.ContainsFunc(fault.Evidence, func(report health.FaultReport) bool {
			return !report.ReportedAt.Before(day)
		}) {
			continue
		}
		// Only classify a report carried on this day. An empty error summary
		// list cannot establish that the device ran error collection.
		mode, _, _ := strings.Cut(fault.Type, ":")
		switch fault.Recurrence {
		case health.FaultRecurrent:
			addReliabilityFinding(e, contracts.ReliabilityFault, true, mode)
		case health.FaultIsolated:
			addReliabilityFinding(e, contracts.ReliabilityFault, false, "")
		}
	}
}

func (s *PostgresRepository) reliabilityPredictions(ctx context.Context, tx *sql.Tx, device string, day, end time.Time, evidence lifecycle.ReliabilityDayEvidence) error {
	rows, err := tx.QueryContext(ctx, `SELECT as_of, health_status, feature_version, prediction
		FROM device_predictions WHERE deployment_id=$1 AND device_id=$2 AND as_of >= $3 AND as_of < $4
		  AND health_status <> 'unknown' ORDER BY as_of, id`, s.deploymentID, device, day, end)
	if err != nil {
		return repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var asOf time.Time
		var status, feature string
		var raw []byte
		if err := rows.Scan(&asOf, &status, &feature, &raw); err != nil {
			return repositoryUnavailable(err)
		}
		var prediction contracts.PredictionV2
		if err := json.Unmarshal(raw, &prediction); err != nil {
			return repositoryUnavailable(fmt.Errorf("decode fleet reliability prediction: %w", err))
		}
		if err := prediction.Validate(); err != nil {
			return repositoryUnavailable(fmt.Errorf("validate fleet reliability prediction: %w", err))
		}
		if prediction.DeviceID != device || prediction.Health.Status != status || !prediction.GeneratedAt.Equal(asOf) {
			return repositoryUnavailable(errReliabilitySourceScope)
		}
		degraded := status == health.HealthStatusDegraded || status == health.HealthStatusCritical
		addReliabilityFinding(evidence, contracts.ReliabilityForecast, degraded, "")
		for _, forecast := range prediction.Forecasts {
			if forecast.Probability >= workflows.ForecastDiagnosticMinProbability {
				addReliabilityFinding(evidence, contracts.ReliabilityForecast, true, forecast.Category)
			}
		}
		if degraded && (feature == contracts.FeatureVersionHDDSMART7DV1 || feature == contracts.FeatureVersionNVMeHealth7DV1) {
			addReliabilityFinding(evidence, contracts.ReliabilityForecast, true, "storage")
		}
	}
	if err := rows.Err(); err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

func (s *PostgresRepository) reliabilityDiagnostics(ctx context.Context, tx *sql.Tx, device string, day, end time.Time, findings reliabilityFindings) error {
	rows, err := tx.QueryContext(ctx, `SELECT r.assignment_id, a.probe_id, a.arguments, r.envelope, r.request_sha256,
		t.category,
		CASE WHEN ae.content IS NOT NULL AND sha256(ae.content)=ae.sha256
		     THEN convert_from(ae.content, 'UTF8')::jsonb = r.envelope ELSE false END
	FROM diagnostic_results r
	JOIN diagnostic_assignments a USING (deployment_id, device_id, assignment_id)
	LEFT JOIN forecast_diagnostic_triggers t USING (deployment_id, device_id, assignment_id)
	LEFT JOIN audit_evidence ae ON ae.deployment_id=r.deployment_id AND ae.device_id=r.device_id
	  AND ae.kind='diagnostic' AND ae.source_ref='diagnostic:' || r.assignment_id
	WHERE r.deployment_id=$1 AND r.device_id=$2 AND r.finished_at >= $3 AND r.finished_at < $4
	  AND r.state='succeeded' AND (t.assignment_id IS NOT NULL OR ae.evidence_id IS NOT NULL)`, s.deploymentID, device, day, end)
	if err != nil {
		return repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, probe string
		var argsRaw, resultRaw, requestDigest []byte
		var triggerCategory sql.NullString
		var audited bool
		if err := rows.Scan(&id, &probe, &argsRaw, &resultRaw, &requestDigest, &triggerCategory, &audited); err != nil {
			return repositoryUnavailable(err)
		}
		if !audited && !triggerCategory.Valid {
			continue
		}
		var args contracts.DiagnosticArgumentsV1
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return repositoryUnavailable(err)
		}
		if err := args.ValidateFor(probe); err != nil {
			return repositoryUnavailable(err)
		}
		var result contracts.DiagnosticResultV1
		if err := json.Unmarshal(resultRaw, &result); err != nil {
			return repositoryUnavailable(err)
		}
		signing, err := result.SigningBytes()
		if err != nil {
			return repositoryUnavailable(err)
		}
		digest, err := contracts.EnvelopeRequestSHA256V1(signing, result.Signature)
		if err != nil || digest != hex.EncodeToString(requestDigest) || result.DeviceID != device ||
			result.DeploymentID != s.deploymentID || result.AssignmentID != id || result.State != "succeeded" {
			return repositoryUnavailable(errReliabilitySourceScope)
		}
		if len(result.Evidence) != 0 {
			findings.addCorroboratedDiagnostic(probe, triggerCategory.String, args)
		}
	}
	if err := rows.Err(); err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

func (f reliabilityFindings) addCorroboratedDiagnostic(probe, category string, args contracts.DiagnosticArgumentsV1) {
	switch probe {
	case contracts.DiagnosticProbeStorageHealthV1:
		id := strings.TrimPrefix(*args.ComponentID, "storage:")
		evidence := f.components["storage"][id]
		if evidence[contracts.ReliabilityWear].Issue || evidence[contracts.ReliabilityLoad].Issue {
			addReliabilityFinding(f.device, contracts.ReliabilityDiagnostic, true, "storage")
			addReliabilityFinding(evidence, contracts.ReliabilityDiagnostic, true, "storage")
		}
	case contracts.DiagnosticProbeSystemErrorsV1:
		fault := f.device[contracts.ReliabilityFault]
		if !fault.Issue {
			return
		}
		if category == "" || category == "fault_recurrence" {
			addReliabilityFinding(f.device, contracts.ReliabilityDiagnostic, true, "")
			for _, mode := range fault.FailureModes {
				addReliabilityFinding(f.device, contracts.ReliabilityDiagnostic, true, mode)
			}
		} else if slices.Contains(fault.FailureModes, category) {
			addReliabilityFinding(f.device, contracts.ReliabilityDiagnostic, true, category)
		}
	}
}

func attachReliabilityComponents(day *lifecycle.ReliabilityDay, raw []byte) error {
	var candidates reliabilityComponentFindings
	if err := json.Unmarshal(raw, &candidates); err != nil {
		return repositoryUnavailable(fmt.Errorf("decode fleet reliability component findings: %w", err))
	}
	if day.Inventory == nil || len(candidates) == 0 {
		return nil
	}
	day.ComponentEvidence = make(map[string]lifecycle.ReliabilityDayEvidence)
	type componentKey struct{ kind, id string }
	matched := make(map[componentKey]string)
	for _, component := range day.Inventory.Components {
		kind, _ := contracts.NormalizeHardwareLabel(component.Type)
		if kind == "disk" {
			kind = "storage"
		}
		id := strings.TrimPrefix(component.ID, kind+":")
		evidence := candidates[kind][id]
		if evidence == nil {
			continue
		}
		key := componentKey{kind, id}
		if prior, exists := matched[key]; exists {
			// Ambiguous aliases supply no component coverage.
			delete(day.ComponentEvidence, prior)
			continue
		}
		matched[key] = component.ID
		day.ComponentEvidence[component.ID] = evidence
	}
	return nil
}
