package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/workflows"
)

const forecastRiskProbabilityMin = 0.50

var (
	// ErrComponentCohortsInvalid indicates malformed or out-of-range cohort query parameters.
	ErrComponentCohortsInvalid = errors.New("invalid component cohorts request")
	// ErrComponentCohortsCorrupt indicates stored inventory or evidence failed integrity checks.
	ErrComponentCohortsCorrupt = errors.New("corrupt cohort inventory or evidence state")
)

type cohortWindowAuditRef struct {
	evidenceID string
	kind       string
	sourceRef  string
	manifestID string
	storedAt   time.Time
}

type cohortTriggeredDiag struct {
	deviceID     string
	window       string
	category     string
	assignmentID string
	probeID      string
	evalSHAHex   string
	componentID  string
	finishedAt   time.Time
	state        string
	reqSHAHex    string
	evidence     []contracts.DiagnosticEvidenceV1
}

type cohortManualDiag struct {
	deviceID     string
	window       string
	category     string
	assignmentID string
	probeID      string
	componentID  string
	finishedAt   time.Time
	state        string
	reqSHAHex    string
	evidence     []contracts.DiagnosticEvidenceV1
}

type cohortPredictionRow struct {
	id             int64
	deviceID       string
	window         string
	asOf           time.Time
	healthStatus   string
	featureVersion string
	evalSHAHex     string
	payloadHex     string
	prediction     contracts.PredictionV2
}

// AggregateComponentCohorts builds a deduplicated cross-device component failure
// cohort report over explicit baseline and current time windows from durable
// inventory revisions, corroborated diagnostics, fault predictions, and
// integrity-checked audit evidence.
func (s *PostgresRepository) AggregateComponentCohorts(ctx context.Context, req contracts.ComponentCohortsRequestV1) (contracts.ComponentCohortsV1, error) {
	if s == nil || s.db == nil {
		return contracts.ComponentCohortsV1{}, ErrRepositoryUnavailable
	}
	if err := req.Validate(); err != nil {
		return contracts.ComponentCohortsV1{}, fmt.Errorf("%w: %v", ErrComponentCohortsInvalid, err)
	}
	now := s.now()
	if req.WindowEnd.After(now) {
		return contracts.ComponentCohortsV1{}, fmt.Errorf("%w: window_end %s exceeds controller time %s",
			ErrComponentCohortsInvalid, req.WindowEnd.UTC().Format(time.RFC3339), now.Format(time.RFC3339))
	}

	hasBaseline := req.BaselineWindowStart != nil && req.BaselineWindowEnd != nil
	minStart := req.WindowStart
	if hasBaseline {
		minStart = *req.BaselineWindowStart
	}

	currentDevices, err := s.loadCohortWindowDevices(ctx, req.WindowEnd, req.DeviceIDs)
	if err != nil {
		return contracts.ComponentCohortsV1{}, err
	}
	var baselineDevices []lifecycle.ComponentCohortDeviceInput
	if hasBaseline {
		baselineDevices, err = s.loadCohortWindowDevices(ctx, *req.BaselineWindowEnd, req.DeviceIDs)
		if err != nil {
			return contracts.ComponentCohortsV1{}, err
		}
	}

	auditIdx, err := s.loadCohortAuditEvidence(ctx, minStart, req.WindowEnd, req.DeviceIDs)
	if err != nil {
		return contracts.ComponentCohortsV1{}, err
	}
	triggeredDiags, err := s.loadTriggeredDiagnostics(ctx, req, minStart)
	if err != nil {
		return contracts.ComponentCohortsV1{}, err
	}
	manualDiags, err := s.loadManualDiagnostics(ctx, req, minStart)
	if err != nil {
		return contracts.ComponentCohortsV1{}, err
	}
	predRows, err := s.loadDegradedPredictions(ctx, req, minStart)
	if err != nil {
		return contracts.ComponentCohortsV1{}, err
	}

	predIDByEval := make(map[string]int64, len(predRows))
	degradedByWindowDevice := make(map[string][]cohortPredictionRow)
	for _, p := range predRows {
		if p.evalSHAHex != "" {
			predIDByEval[p.window+"|"+p.deviceID+"|"+p.evalSHAHex] = p.id
		}
		wdKey := p.window + "|" + p.deviceID
		degradedByWindowDevice[wdKey] = append(degradedByWindowDevice[wdKey], p)
	}

	observations := make([]lifecycle.ComponentFailureObservation, 0, len(triggeredDiags)+len(predRows)+len(manualDiags))
	coveredEvalCats := make(map[string]bool)
	coveredEvalAny := make(map[string]bool)
	emittedAuditSHAs := make(map[string]bool)

	lookupManifest := func(deviceID, kind, sourceRef, shaHex string) string {
		if sourceRef != "" {
			for _, ref := range auditIdx.bySource[deviceID+"|"+kind+"|"+sourceRef] {
				if ref.manifestID != "" {
					return ref.manifestID
				}
			}
		}
		for _, ref := range auditIdx.byDiagSHA[deviceID+"|"+shaHex] {
			if ref.manifestID != "" {
				return ref.manifestID
			}
		}
		for _, ref := range auditIdx.bySHA[deviceID+"|"+shaHex] {
			if ref.manifestID != "" {
				return ref.manifestID
			}
		}
		return ""
	}
	appendAuditDuplicates := func(deviceID, window, compID, compType, assignmentID, predictionID, shaHex string) {
		refs := auditIdx.bySHA[deviceID+"|"+shaHex]
		if len(refs) <= 1 {
			return
		}
		key := window + "|" + deviceID + "|" + compID + "|" + compType + "|" + shaHex
		if emittedAuditSHAs[key] {
			return
		}
		emittedAuditSHAs[key] = true
		for i := 1; i < len(refs); i++ {
			ref := refs[i]
			observations = append(observations, lifecycle.ComponentFailureObservation{
				DeviceID:        deviceID,
				Window:          window,
				ObservedAt:      ref.storedAt,
				SourceKind:      contracts.ComponentFailureSourceAuditEvidence,
				SourceReference: ref.evidenceID + "/" + ref.sourceRef,
				EvidenceSHA256:  shaHex,
				ComponentID:     compID,
				ComponentType:   compType,
				ManifestID:      ref.manifestID,
				AssignmentID:    assignmentID,
				PredictionID:    predictionID,
			})
		}
	}
	emitDiagEvidence := func(deviceID, window, compID, compType, assignmentID, probeID, predID, reqSHA string, finishedAt time.Time, evList []contracts.DiagnosticEvidenceV1) {
		baseManifest := lookupManifest(deviceID, string(contracts.AuditEvidenceDiagnostic), assignmentID, reqSHA)
		if len(evList) == 0 {
			observations = append(observations, lifecycle.ComponentFailureObservation{
				DeviceID:        deviceID,
				Window:          window,
				ObservedAt:      finishedAt,
				SourceKind:      contracts.ComponentFailureSourceDiagnostic,
				SourceReference: probeID + "/" + assignmentID,
				EvidenceSHA256:  reqSHA,
				ComponentID:     compID,
				ComponentType:   compType,
				ManifestID:      baseManifest,
				AssignmentID:    assignmentID,
				PredictionID:    predID,
			})
			appendAuditDuplicates(deviceID, window, compID, compType, assignmentID, predID, reqSHA)
			return
		}
		for _, ev := range evList {
			shaLower := strings.ToLower(ev.SHA256)
			manifestID := baseManifest
			if manifestID == "" {
				manifestID = lookupManifest(deviceID, string(contracts.AuditEvidenceDiagnostic), assignmentID, shaLower)
			}
			observations = append(observations, lifecycle.ComponentFailureObservation{
				DeviceID:        deviceID,
				Window:          window,
				ObservedAt:      finishedAt,
				SourceKind:      contracts.ComponentFailureSourceDiagnostic,
				SourceReference: probeID + "/" + assignmentID + "/" + ev.ReferenceID,
				EvidenceSHA256:  shaLower,
				ComponentID:     compID,
				ComponentType:   compType,
				ManifestID:      manifestID,
				AssignmentID:    assignmentID,
				PredictionID:    predID,
			})
			appendAuditDuplicates(deviceID, window, compID, compType, assignmentID, predID, shaLower)
		}
	}

	// 1. Forecast-triggered diagnostics (authoritative component binding + probe status).
	for _, td := range triggeredDiags {
		var predID string
		if td.evalSHAHex != "" {
			if id, ok := predIDByEval[td.window+"|"+td.deviceID+"|"+td.evalSHAHex]; ok {
				predID = strconv.FormatInt(id, 10)
			}
			coveredEvalAny[td.window+"|"+td.deviceID+"|"+td.evalSHAHex] = true
			coveredEvalCats[td.window+"|"+td.deviceID+"|"+td.evalSHAHex+"|"+td.category] = true
		}
		if td.state != "succeeded" {
			observations = append(observations, lifecycle.ComponentFailureObservation{
				DeviceID:        td.deviceID,
				Window:          td.window,
				ObservedAt:      td.finishedAt,
				SourceKind:      contracts.ComponentFailureSourceDiagnostic,
				SourceReference: td.probeID + "/" + td.assignmentID,
				EvidenceSHA256:  td.reqSHAHex,
				ComponentID:     td.componentID,
				ComponentType:   td.category,
				AssignmentID:    td.assignmentID,
				PredictionID:    predID,
				IsFailedProbe:   true,
			})
			continue
		}
		emitDiagEvidence(td.deviceID, td.window, td.componentID, td.category, td.assignmentID, td.probeID, predID, td.reqSHAHex, td.finishedAt, td.evidence)
	}

	// 2. Manual diagnostics: failed probes always excluded; succeeded probes only
	// count when they corroborate an active degraded/critical prediction for the device.
	manualByWindowDeviceCat := make(map[string][]cohortManualDiag)
	for _, md := range manualDiags {
		if md.state != "succeeded" {
			observations = append(observations, lifecycle.ComponentFailureObservation{
				DeviceID:        md.deviceID,
				Window:          md.window,
				ObservedAt:      md.finishedAt,
				SourceKind:      contracts.ComponentFailureSourceDiagnostic,
				SourceReference: md.probeID + "/" + md.assignmentID,
				EvidenceSHA256:  md.reqSHAHex,
				ComponentID:     md.componentID,
				ComponentType:   md.category,
				AssignmentID:    md.assignmentID,
				IsFailedProbe:   true,
			})
			continue
		}
		wdKey := md.window + "|" + md.deviceID
		if len(degradedByWindowDevice[wdKey]) == 0 {
			// Routine successful probe on a device without degraded/critical fault signals.
			continue
		}
		catKey := md.window + "|" + md.deviceID + "|" + md.category
		manualByWindowDeviceCat[catKey] = append(manualByWindowDeviceCat[catKey], md)
	}

	// 3. Degraded/critical predictions not already covered by forecast-triggered diagnostics.
	for _, p := range predRows {
		cats := elevatedForecastCategories(p.prediction, p.featureVersion)
		digestHex := p.evalSHAHex
		if digestHex == "" {
			digestHex = p.payloadHex
		}
		predIDStr := strconv.FormatInt(p.id, 10)
		predManifest := lookupManifest(p.deviceID, string(contracts.AuditEvidencePrediction), predIDStr, digestHex)
		if len(cats) == 0 {
			if p.evalSHAHex != "" && coveredEvalAny[p.window+"|"+p.deviceID+"|"+p.evalSHAHex] {
				continue
			}
			// Prediction lacked category metadata; record unattributed observation so
			// it surfaces in MissingComponentMetadataReports rather than vanishing.
			observations = append(observations, lifecycle.ComponentFailureObservation{
				DeviceID:        p.deviceID,
				Window:          p.window,
				ObservedAt:      p.asOf,
				SourceKind:      contracts.ComponentFailureSourcePrediction,
				SourceReference: "prediction/" + predIDStr,
				EvidenceSHA256:  digestHex,
				ManifestID:      predManifest,
				PredictionID:    predIDStr,
			})
			continue
		}
		for _, cat := range cats {
			manualKey := p.window + "|" + p.deviceID + "|" + cat
			hadManual := false
			if mds := manualByWindowDeviceCat[manualKey]; len(mds) > 0 {
				for _, md := range mds {
					emitDiagEvidence(md.deviceID, md.window, md.componentID, cat, md.assignmentID, md.probeID, predIDStr, md.reqSHAHex, md.finishedAt, md.evidence)
				}
				delete(manualByWindowDeviceCat, manualKey)
				hadManual = true
			}
			// Check system_errors.v1 manual diagnostics that carry an explicit ComponentID.
			if sysMDs := manualByWindowDeviceCat[p.window+"|"+p.deviceID+"|"]; len(sysMDs) > 0 {
				for _, md := range sysMDs {
					emitDiagEvidence(md.deviceID, md.window, md.componentID, cat, md.assignmentID, md.probeID, predIDStr, md.reqSHAHex, md.finishedAt, md.evidence)
				}
				delete(manualByWindowDeviceCat, p.window+"|"+p.deviceID+"|")
				hadManual = true
			}
			if hadManual || (p.evalSHAHex != "" && coveredEvalCats[p.window+"|"+p.deviceID+"|"+p.evalSHAHex+"|"+cat]) {
				continue
			}

			observations = append(observations, lifecycle.ComponentFailureObservation{
				DeviceID:        p.deviceID,
				Window:          p.window,
				ObservedAt:      p.asOf,
				SourceKind:      contracts.ComponentFailureSourcePrediction,
				SourceReference: "prediction/" + predIDStr + "/" + cat,
				EvidenceSHA256:  digestHex,
				ComponentType:   cat,
				ManifestID:      predManifest,
				PredictionID:    predIDStr,
			})
			appendAuditDuplicates(p.deviceID, p.window, "", cat, "", predIDStr, digestHex)
		}
	}

	report, err := lifecycle.AggregateComponentCohorts(lifecycle.ComponentCohortInput{
		Request:         req,
		GeneratedAt:     now,
		Devices:         currentDevices,
		BaselineDevices: baselineDevices,
		Observations:    observations,
	})
	if err != nil {
		return contracts.ComponentCohortsV1{}, fmt.Errorf("%w: %v", ErrComponentCohortsInvalid, err)
	}
	return report, nil
}

func (s *PostgresRepository) loadCohortWindowDevices(ctx context.Context, cutoff time.Time, deviceFilter []string) ([]lifecycle.ComponentCohortDeviceInput, error) {
	query := `
SELECT d.device_id, ir.revision, ir.observed_at, ir.inventory
FROM device_enrollments d
LEFT JOIN LATERAL (
	SELECT revision, observed_at, inventory
	FROM inventory_revisions
	WHERE deployment_id = d.deployment_id
	  AND device_id = d.device_id
	  AND observed_at < $2
	ORDER BY observed_at DESC, revision DESC
	LIMIT 1
) ir ON true
WHERE d.deployment_id = $1 AND d.enrolled_at < $2`
	args := []any{s.deploymentID, cutoff.UTC()}
	if len(deviceFilter) > 0 {
		query += ` AND d.device_id = ANY($3)`
		args = append(args, deviceFilter)
	}
	query += ` ORDER BY d.device_id ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()

	var devices []lifecycle.ComponentCohortDeviceInput
	for rows.Next() {
		var (
			deviceID   string
			rev        *int64
			observedAt *time.Time
			invRaw     []byte
		)
		if err := rows.Scan(&deviceID, &rev, &observedAt, &invRaw); err != nil {
			return nil, repositoryReadError(err)
		}
		entry := lifecycle.ComponentCohortDeviceInput{DeviceID: deviceID}
		if rev != nil && observedAt != nil {
			if *rev < 1 {
				return nil, fmt.Errorf("%w: invalid inventory revision %d for %s", ErrComponentCohortsCorrupt, *rev, deviceID)
			}
			var inv contracts.InventoryV2
			if err := json.Unmarshal(invRaw, &inv); err != nil {
				return nil, fmt.Errorf("%w: corrupt inventory JSON for %s: %v", ErrComponentCohortsCorrupt, deviceID, err)
			}
			if err := inv.Validate(); err != nil {
				return nil, fmt.Errorf("%w: invalid stored inventory for %s: %v", ErrComponentCohortsCorrupt, deviceID, err)
			}
			entry.HasInventory = true
			entry.InventoryRevision = uint64(*rev)
			entry.ObservedAt = observedAt.UTC()
			entry.Inventory = inv
		}
		devices = append(devices, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	return devices, nil
}

func (s *PostgresRepository) loadCohortSamplingDevices(ctx context.Context, windowStart, windowEnd time.Time, deviceFilter []string) ([]lifecycle.ComponentCohortDeviceInput, error) {
	devices, err := s.loadCohortWindowDevices(ctx, windowEnd, deviceFilter)
	if err != nil {
		return nil, err
	}
	if len(devices) == 0 {
		return devices, nil
	}

	query := `
SELECT device_id, date_trunc('day', collected_at AT TIME ZONE 'UTC')
FROM device_evidence
WHERE deployment_id = $1 AND collected_at >= $2 AND collected_at < $3`
	args := []any{s.deploymentID, windowStart.UTC(), windowEnd.UTC()}
	if len(deviceFilter) > 0 {
		query += ` AND device_id = ANY($4)`
		args = append(args, deviceFilter)
	}
	query += ` GROUP BY device_id, date_trunc('day', collected_at AT TIME ZONE 'UTC') ORDER BY device_id, date_trunc('day', collected_at AT TIME ZONE 'UTC')`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()

	samplesByDevice := make(map[string][]time.Time)
	for rows.Next() {
		var deviceID string
		var sampledDay time.Time
		if err := rows.Scan(&deviceID, &sampledDay); err != nil {
			return nil, repositoryReadError(err)
		}
		samplesByDevice[deviceID] = append(samplesByDevice[deviceID], sampledDay.UTC())
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	for i := range devices {
		devices[i].SampleDays = samplesByDevice[devices[i].DeviceID]
	}
	return devices, nil
}

type cohortAuditIndex struct {
	bySHA     map[string][]cohortWindowAuditRef
	byDiagSHA map[string][]cohortWindowAuditRef
	bySource  map[string][]cohortWindowAuditRef
}

func (s *PostgresRepository) loadCohortAuditEvidence(ctx context.Context, minStart, maxEnd time.Time, deviceFilter []string) (cohortAuditIndex, error) {
	query := `
SELECT ae.evidence_id, ae.kind, ae.device_id, ae.source_ref, ae.content, ae.sha256, ae.stored_at,
       COALESCE(ame.manifest_id, '')
FROM audit_evidence ae
LEFT JOIN audit_manifest_evidence ame
  ON ame.deployment_id = ae.deployment_id AND ame.reference_id = ae.evidence_id
WHERE ae.deployment_id = $1 AND ae.stored_at >= $2 AND ae.stored_at < $3`
	args := []any{s.deploymentID, minStart.UTC(), maxEnd.UTC()}
	if len(deviceFilter) > 0 {
		query += ` AND ae.device_id = ANY($4)`
		args = append(args, deviceFilter)
	}
	query += ` ORDER BY ae.stored_at ASC, ae.evidence_id ASC, ame.manifest_id DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return cohortAuditIndex{}, repositoryReadError(err)
	}
	defer rows.Close()

	idx := cohortAuditIndex{
		bySHA:     make(map[string][]cohortWindowAuditRef),
		byDiagSHA: make(map[string][]cohortWindowAuditRef),
		bySource:  make(map[string][]cohortWindowAuditRef),
	}
	seenEvidence := make(map[string]struct{})
	for rows.Next() {
		var (
			evidenceID, kind, deviceID, sourceRef, manifestID string
			content, shaBytes                                 []byte
			storedAt                                          time.Time
		)
		if err := rows.Scan(&evidenceID, &kind, &deviceID, &sourceRef, &content, &shaBytes, &storedAt, &manifestID); err != nil {
			return cohortAuditIndex{}, repositoryReadError(err)
		}
		if len(shaBytes) != 32 {
			return cohortAuditIndex{}, fmt.Errorf("%w: invalid digest length on audit evidence %s", ErrComponentCohortsCorrupt, evidenceID)
		}
		sum := sha256.Sum256(content)
		if !bytes.Equal(sum[:], shaBytes) {
			return cohortAuditIndex{}, fmt.Errorf("%w: audit evidence %s failed content digest verification", ErrComponentCohortsCorrupt, evidenceID)
		}
		if _, exists := seenEvidence[evidenceID]; exists {
			continue
		}
		seenEvidence[evidenceID] = struct{}{}
		ref := cohortWindowAuditRef{
			evidenceID: evidenceID,
			kind:       kind,
			sourceRef:  sourceRef,
			manifestID: manifestID,
			storedAt:   storedAt.UTC(),
		}
		shaHex := hex.EncodeToString(shaBytes)
		idx.bySHA[deviceID+"|"+shaHex] = append(idx.bySHA[deviceID+"|"+shaHex], ref)
		idx.bySource[deviceID+"|"+kind+"|"+sourceRef] = append(idx.bySource[deviceID+"|"+kind+"|"+sourceRef], ref)
		if kind == string(contracts.AuditEvidenceDiagnostic) {
			var dr contracts.DiagnosticResultV1
			if err := json.Unmarshal(content, &dr); err == nil {
				if dr.AssignmentID != "" {
					idx.bySource[deviceID+"|"+kind+"|"+dr.AssignmentID] = append(idx.bySource[deviceID+"|"+kind+"|"+dr.AssignmentID], ref)
				}
				for _, ev := range dr.Evidence {
					evHex := strings.ToLower(ev.SHA256)
					idx.byDiagSHA[deviceID+"|"+evHex] = append(idx.byDiagSHA[deviceID+"|"+evHex], ref)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return cohortAuditIndex{}, repositoryReadError(err)
	}
	return idx, nil
}

func (s *PostgresRepository) loadTriggeredDiagnostics(ctx context.Context, req contracts.ComponentCohortsRequestV1, minStart time.Time) ([]cohortTriggeredDiag, error) {
	query := `
SELECT t.device_id, t.category, t.assignment_id, t.probe_id, t.evaluation_sha256,
       a.arguments, r.finished_at, r.state, r.request_sha256, r.evidence
FROM forecast_diagnostic_triggers t
JOIN diagnostic_assignments a
  ON a.deployment_id = t.deployment_id AND a.assignment_id = t.assignment_id
JOIN diagnostic_results r
  ON r.deployment_id = a.deployment_id AND r.assignment_id = a.assignment_id
WHERE t.deployment_id = $1 AND r.finished_at >= $2 AND r.finished_at < $3`
	args := []any{s.deploymentID, minStart.UTC(), req.WindowEnd.UTC()}
	if len(req.DeviceIDs) > 0 {
		query += ` AND t.device_id = ANY($4)`
		args = append(args, req.DeviceIDs)
	}
	query += ` ORDER BY r.finished_at ASC, t.device_id ASC, t.assignment_id ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()

	var out []cohortTriggeredDiag
	for rows.Next() {
		var (
			deviceID, category, assignmentID, probeID, state string
			evalSHA, reqSHA, argsRaw, evRaw                  []byte
			finishedAt                                       time.Time
		)
		if err := rows.Scan(&deviceID, &category, &assignmentID, &probeID, &evalSHA, &argsRaw, &finishedAt, &state, &reqSHA, &evRaw); err != nil {
			return nil, repositoryReadError(err)
		}
		window, ok := assignWindow(finishedAt.UTC(), req)
		if !ok {
			continue
		}
		if len(evalSHA) != 32 || len(reqSHA) != 32 {
			return nil, fmt.Errorf("%w: invalid diagnostic digest length for assignment %s", ErrComponentCohortsCorrupt, assignmentID)
		}
		var parsedArgs contracts.DiagnosticArgumentsV1
		if err := json.Unmarshal(argsRaw, &parsedArgs); err != nil {
			return nil, fmt.Errorf("%w: corrupt assignment arguments %s: %v", ErrComponentCohortsCorrupt, assignmentID, err)
		}
		var ev []contracts.DiagnosticEvidenceV1
		if err := json.Unmarshal(evRaw, &ev); err != nil {
			return nil, fmt.Errorf("%w: corrupt diagnostic evidence %s: %v", ErrComponentCohortsCorrupt, assignmentID, err)
		}
		var compID string
		if parsedArgs.ComponentID != nil {
			compID = *parsedArgs.ComponentID
		}
		out = append(out, cohortTriggeredDiag{
			deviceID:     deviceID,
			window:       window,
			category:     category,
			assignmentID: assignmentID,
			probeID:      probeID,
			evalSHAHex:   hex.EncodeToString(evalSHA),
			componentID:  compID,
			finishedAt:   finishedAt.UTC(),
			state:        state,
			reqSHAHex:    hex.EncodeToString(reqSHA),
			evidence:     ev,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	return out, nil
}

func (s *PostgresRepository) loadManualDiagnostics(ctx context.Context, req contracts.ComponentCohortsRequestV1, minStart time.Time) ([]cohortManualDiag, error) {
	query := `
SELECT a.device_id, a.assignment_id, a.probe_id, a.arguments,
       r.finished_at, r.state, r.request_sha256, r.evidence
FROM diagnostic_assignments a
JOIN diagnostic_results r
  ON r.deployment_id = a.deployment_id AND r.assignment_id = a.assignment_id
WHERE a.deployment_id = $1 AND r.finished_at >= $2 AND r.finished_at < $3
  AND NOT EXISTS (
	SELECT 1 FROM forecast_diagnostic_triggers t
	WHERE t.deployment_id = a.deployment_id AND t.assignment_id = a.assignment_id
  )`
	args := []any{s.deploymentID, minStart.UTC(), req.WindowEnd.UTC()}
	if len(req.DeviceIDs) > 0 {
		query += ` AND a.device_id = ANY($4)`
		args = append(args, req.DeviceIDs)
	}
	query += ` ORDER BY r.finished_at ASC, a.device_id ASC, a.assignment_id ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()

	var out []cohortManualDiag
	for rows.Next() {
		var (
			deviceID, assignmentID, probeID, state string
			reqSHA, argsRaw, evRaw                 []byte
			finishedAt                             time.Time
		)
		if err := rows.Scan(&deviceID, &assignmentID, &probeID, &argsRaw, &finishedAt, &state, &reqSHA, &evRaw); err != nil {
			return nil, repositoryReadError(err)
		}
		window, ok := assignWindow(finishedAt.UTC(), req)
		if !ok {
			continue
		}
		if len(reqSHA) != 32 {
			return nil, fmt.Errorf("%w: invalid diagnostic result digest %s", ErrComponentCohortsCorrupt, assignmentID)
		}
		var parsedArgs contracts.DiagnosticArgumentsV1
		if err := json.Unmarshal(argsRaw, &parsedArgs); err != nil {
			return nil, fmt.Errorf("%w: corrupt assignment arguments %s: %v", ErrComponentCohortsCorrupt, assignmentID, err)
		}
		var ev []contracts.DiagnosticEvidenceV1
		if err := json.Unmarshal(evRaw, &ev); err != nil {
			return nil, fmt.Errorf("%w: corrupt diagnostic evidence %s: %v", ErrComponentCohortsCorrupt, assignmentID, err)
		}
		var compID string
		if parsedArgs.ComponentID != nil {
			compID = *parsedArgs.ComponentID
		}
		out = append(out, cohortManualDiag{
			deviceID:     deviceID,
			window:       window,
			category:     probeCategory(probeID),
			assignmentID: assignmentID,
			probeID:      probeID,
			componentID:  compID,
			finishedAt:   finishedAt.UTC(),
			state:        state,
			reqSHAHex:    hex.EncodeToString(reqSHA),
			evidence:     ev,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	return out, nil
}

func (s *PostgresRepository) loadDegradedPredictions(ctx context.Context, req contracts.ComponentCohortsRequestV1, minStart time.Time) ([]cohortPredictionRow, error) {
	query := `
SELECT id, device_id, as_of, health_status, feature_version, evaluation_sha256, evidence_payload_sha256, prediction
FROM device_predictions
WHERE deployment_id = $1
  AND as_of >= $2 AND as_of < $3
  AND health_status IN ('degraded', 'critical')`
	args := []any{s.deploymentID, minStart.UTC(), req.WindowEnd.UTC()}
	if len(req.DeviceIDs) > 0 {
		query += ` AND device_id = ANY($4)`
		args = append(args, req.DeviceIDs)
	}
	query += ` ORDER BY as_of ASC, device_id ASC, id ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()

	var out []cohortPredictionRow
	for rows.Next() {
		var (
			id                                     int64
			deviceID, healthStatus, featureVersion string
			asOf                                   time.Time
			evalSHA, payloadSHA, predRaw           []byte
		)
		if err := rows.Scan(&id, &deviceID, &asOf, &healthStatus, &featureVersion, &evalSHA, &payloadSHA, &predRaw); err != nil {
			return nil, repositoryReadError(err)
		}
		window, ok := assignWindow(asOf.UTC(), req)
		if !ok {
			continue
		}
		var pred contracts.PredictionV2
		if err := json.Unmarshal(predRaw, &pred); err != nil {
			return nil, fmt.Errorf("%w: corrupt prediction JSON %d for %s: %v", ErrComponentCohortsCorrupt, id, deviceID, err)
		}
		if err := pred.Validate(); err != nil {
			return nil, fmt.Errorf("%w: invalid stored prediction %d for %s: %v", ErrComponentCohortsCorrupt, id, deviceID, err)
		}
		var evalHex, payloadHex string
		if len(evalSHA) > 0 {
			if len(evalSHA) != 32 {
				return nil, fmt.Errorf("%w: invalid evaluation_sha256 length on prediction %d", ErrComponentCohortsCorrupt, id)
			}
			evalHex = hex.EncodeToString(evalSHA)
		}
		if len(payloadSHA) > 0 {
			if len(payloadSHA) != 32 {
				return nil, fmt.Errorf("%w: invalid evidence_payload_sha256 length on prediction %d", ErrComponentCohortsCorrupt, id)
			}
			payloadHex = hex.EncodeToString(payloadSHA)
		}
		out = append(out, cohortPredictionRow{
			id:             id,
			deviceID:       deviceID,
			window:         window,
			asOf:           asOf.UTC(),
			healthStatus:   healthStatus,
			featureVersion: featureVersion,
			evalSHAHex:     evalHex,
			payloadHex:     payloadHex,
			prediction:     pred,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	return out, nil
}

func assignWindow(at time.Time, req contracts.ComponentCohortsRequestV1) (string, bool) {
	if req.BaselineWindowStart != nil && req.BaselineWindowEnd != nil {
		if !at.Before(*req.BaselineWindowStart) && at.Before(*req.BaselineWindowEnd) {
			return contracts.ComponentCohortWindowBaseline, true
		}
	}
	if !at.Before(req.WindowStart) && at.Before(req.WindowEnd) {
		return contracts.ComponentCohortWindowCurrent, true
	}
	return "", false
}

func probeCategory(probeID string) string {
	switch probeID {
	case contracts.DiagnosticProbeStorageHealthV1:
		return "storage"
	default:
		return ""
	}
}

func elevatedForecastCategories(pred contracts.PredictionV2, featureVersion string) []string {
	seen := make(map[string]struct{})
	var out []string
	var maxProb float64
	for _, f := range pred.Forecasts {
		if f.Probability > maxProb {
			maxProb = f.Probability
		}
		if f.Probability >= forecastRiskProbabilityMin {
			if _, ok := seen[f.Category]; !ok {
				seen[f.Category] = struct{}{}
				out = append(out, f.Category)
			}
		}
	}
	if len(out) > 0 {
		return out
	}
	if maxProb > 0 {
		for _, f := range pred.Forecasts {
			if f.Probability == maxProb {
				if _, ok := seen[f.Category]; !ok {
					seen[f.Category] = struct{}{}
					out = append(out, f.Category)
				}
			}
		}
		return out
	}
	// When Forecast array is empty, consult the deterministic diagnostic policy
	// mapped from feature/health provenance (e.g. SMART storage telemetry -> "storage").
	for _, plan := range workflows.PlanForecastDiagnostics(&pred.Health, featureVersion, pred.Forecasts, forecastRiskProbabilityMin) {
		if plan.Category != "" {
			if _, ok := seen[plan.Category]; !ok {
				seen[plan.Category] = struct{}{}
				out = append(out, plan.Category)
			}
		}
	}
	return out
}

func decodeCohortRequest(w http.ResponseWriter, r *http.Request, deploymentID string, req *contracts.ComponentCohortsRequestV1) bool {
	setNoStoreHeaders(w)
	if _, err := parseScopedQuery(r, deploymentID, false); err != nil {
		if errors.Is(err, ErrDeviceStateScope) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "selected deployment is not available"})
			return false
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid component cohort query"})
		return false
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "application/json content type required"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "component cohort request too large"})
			return false
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return false
	}
	if err := json.Unmarshal(body, req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid component cohort request JSON"})
		return false
	}
	return true
}

func (s *DeviceStateService) aggregateComponentCohorts(w http.ResponseWriter, r *http.Request) {
	var req contracts.ComponentCohortsRequestV1
	if !decodeCohortRequest(w, r, s.repository.deploymentID, &req) {
		return
	}
	report, err := s.repository.AggregateComponentCohorts(r.Context(), req)
	if err != nil {
		componentCohortsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *DeviceStateService) recommendComponentBatches(w http.ResponseWriter, r *http.Request) {
	var req contracts.ComponentCohortsRequestV1
	if !decodeCohortRequest(w, r, s.repository.deploymentID, &req) {
		return
	}
	report, err := s.repository.AggregateComponentCohorts(r.Context(), req)
	if err != nil {
		componentCohortsError(w, err)
		return
	}
	currentDevices, err := s.repository.loadCohortSamplingDevices(r.Context(), req.WindowStart, req.WindowEnd, req.DeviceIDs)
	if err != nil {
		componentCohortsError(w, err)
		return
	}
	var baselineDevices []lifecycle.ComponentCohortDeviceInput
	if req.BaselineWindowStart != nil {
		baselineDevices, err = s.repository.loadCohortSamplingDevices(r.Context(), *req.BaselineWindowStart, *req.BaselineWindowEnd, req.DeviceIDs)
		if err != nil {
			componentCohortsError(w, err)
			return
		}
	}
	coverage, err := lifecycle.BuildComponentBatchSamplingCoverage(report, req, currentDevices, baselineDevices)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cohort sampling coverage failed batch recommendation integrity checks"})
		return
	}
	recommendations, err := lifecycle.RecommendComponentBatches(report, coverage)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cohort evidence failed batch recommendation integrity checks"})
		return
	}
	writeJSON(w, http.StatusOK, recommendations)
}

func componentCohortsError(w http.ResponseWriter, err error) {
	setNoStoreHeaders(w)
	switch {
	case errors.Is(err, ErrComponentCohortsInvalid):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrRepositoryUnavailable):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "repository unavailable"})
	case errors.Is(err, ErrComponentCohortsCorrupt):
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored cohort evidence or inventory failed integrity verification"})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to aggregate component cohorts"})
	}
}
