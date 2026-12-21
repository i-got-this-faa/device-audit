package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

// ConsoleFleet returns a read/query adapter backed by PostgreSQL for the
// console fleet hierarchy, component trends, batch recommendations, and diagnostic history views.
func (s *PostgresRepository) ConsoleFleet() webconsole.FleetConsole {
	return s
}

// LatestDeviceInventory satisfies webconsole.DeviceInventoryReader so device
// detail views display the latest durable component inventory revision when present.
func (c consoleDevices) LatestDeviceInventory(ctx context.Context, deviceID string) (contracts.InventoryRecordV1, bool, error) {
	rec, err := c.repository.Inventory(ctx, deviceID, 0)
	if err != nil {
		if errors.Is(err, ErrRepositoryNotFound) {
			return contracts.InventoryRecordV1{}, false, nil
		}
		return contracts.InventoryRecordV1{}, false, consoleDeviceError(err)
	}
	return rec, true, nil
}

// LatestDeviceInventories batches the latest durable inventory lookup for a
// page of enrolled devices into a single query.
func (c consoleDevices) LatestDeviceInventories(ctx context.Context, deviceIDs []string) (map[string]contracts.InventoryRecordV1, error) {
	records, err := c.repository.LatestInventories(ctx, deviceIDs)
	var unreadable webconsole.InventoryLookupErrors
	if err != nil && !errors.As(err, &unreadable) {
		return nil, consoleDeviceError(err)
	}
	return records, err
}

// FleetDevices returns bounded keyset-paginated hierarchy devices and missing metadata
// accounting for enterprise, group, network-segment, or single-device scope.
func (s *PostgresRepository) FleetDevices(ctx context.Context, q webconsole.FleetDevicesQuery) (webconsole.FleetDevicesResponse, error) {
	if q.DeploymentID != "" && q.DeploymentID != s.deploymentID {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetScopeDenied
	}
	scope := q.Scope
	if scope == "" {
		scope = webconsole.FleetScopeEnterprise
	}
	if err := webconsole.ValidateFleetScope(scope, q.GroupID, q.NetworkSegmentID, q.DeviceID); err != nil {
		return webconsole.FleetDevicesResponse{}, err
	}
	if q.GroupID != "" && !repositoryIDPattern.MatchString(q.GroupID) {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetQueryInvalid
	}
	if q.NetworkSegmentID != "" && !repositoryIDPattern.MatchString(q.NetworkSegmentID) {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetQueryInvalid
	}
	if q.DeviceID != "" && !repositoryIDPattern.MatchString(q.DeviceID) {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetQueryInvalid
	}
	if q.ComponentType != "" && !repositoryIDPattern.MatchString(q.ComponentType) {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetQueryInvalid
	}
	if q.After != "" && !repositoryIDPattern.MatchString(q.After) {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetQueryInvalid
	}
	limit := q.Limit
	if limit == 0 {
		limit = webconsole.DefaultFleetPageLimit
	}
	if limit < 1 || limit > webconsole.MaxFleetPageLimit {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetQueryInvalid
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return webconsole.FleetDevicesResponse{}, repositoryUnavailable(err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
SELECT d.device_id, d.signing_key_id, d.enrolled_at, d.revoked_at,
       ir.revision, ir.observed_at, ir.inventory, COALESCE(n.name, '')
FROM device_enrollments d
LEFT JOIN device_names n ON n.deployment_id = d.deployment_id AND n.device_id = d.device_id
LEFT JOIN LATERAL (
	SELECT revision, observed_at, inventory
	FROM inventory_revisions
	WHERE deployment_id = d.deployment_id AND device_id = d.device_id
	ORDER BY revision DESC LIMIT 1
) ir ON true
WHERE d.deployment_id = $1
ORDER BY d.device_id COLLATE "C" ASC`, s.deploymentID)
	if err != nil {
		return webconsole.FleetDevicesResponse{}, repositoryUnavailable(err)
	}
	defer rows.Close()

	groupSet := map[string]struct{}{}
	segmentSet := map[string]struct{}{}
	compTypeSet := map[string]struct{}{}
	var matched []webconsole.FleetDeviceSummary
	var deviceFound bool
	var meta webconsole.FleetMetadataSummary

	for rows.Next() {
		var (
			deviceID, signingKeyID string
			name                   string
			enrolledAt             time.Time
			revokedAt              *time.Time
			invRev                 *uint64
			invObs                 *time.Time
			invRaw                 []byte
		)
		if err := rows.Scan(&deviceID, &signingKeyID, &enrolledAt, &revokedAt,
			&invRev, &invObs, &invRaw, &name,
		); err != nil {
			return webconsole.FleetDevicesResponse{}, repositoryUnavailable(err)
		}

		item := webconsole.FleetDeviceSummary{
			DeviceID:     deviceID,
			Name:         name,
			SigningKeyID: signingKeyID,
			EnrolledAt:   enrolledAt.UTC().Format(time.RFC3339),
			Components:   []webconsole.InventoryComponentRow{},
		}
		if revokedAt != nil {
			item.RevokedAt = revokedAt.UTC().Format(time.RFC3339)
		}
		if invRev != nil && invObs != nil {
			var inv contracts.InventoryV2
			if err := json.Unmarshal(invRaw, &inv); err != nil {
				return webconsole.FleetDevicesResponse{}, repositoryUnavailable(err)
			}
			item.HasInventory = true
			item.InventoryRevision = *invRev
			item.InventoryObservedAt = invObs.UTC().Format(time.RFC3339)
			item.GroupID = inv.GroupID
			item.NetworkSegmentID = inv.NetworkSegmentID
			if inv.GroupID != "" {
				groupSet[inv.GroupID] = struct{}{}
			}
			if inv.NetworkSegmentID != "" {
				segmentSet[inv.NetworkSegmentID] = struct{}{}
			}
			for _, comp := range inv.Components {
				if comp.Type != "" {
					compTypeSet[comp.Type] = struct{}{}
				}
				missing := strings.TrimSpace(comp.Model) == ""
				if missing {
					item.MissingModelCount++
				}
				item.Components = append(item.Components, webconsole.InventoryComponentRow{
					ID:           comp.ID,
					Type:         comp.Type,
					Model:        comp.Model,
					MissingModel: missing,
				})
			}
		}

		if q.DeviceID != "" && deviceID == q.DeviceID {
			deviceFound = true
		}

		if !deviceMatchesFleetScope(item, scope, q.GroupID, q.NetworkSegmentID, q.DeviceID) {
			continue
		}

		meta.EnrolledDevicesInScope++
		if !item.HasInventory {
			meta.MissingInventoryDevices++
		} else {
			meta.InventoriedDevicesInScope++
			if item.GroupID == "" {
				meta.MissingGroupDevices++
			}
			if item.NetworkSegmentID == "" {
				meta.MissingNetworkSegmentDevices++
			}
			for _, comp := range item.Components {
				if q.ComponentType != "" && comp.Type != q.ComponentType {
					continue
				}
				if comp.MissingModel {
					meta.ComponentsWithoutModelCount++
				}
			}
		}

		if q.ComponentType != "" && !deviceHasComponentType(item, q.ComponentType) {
			continue
		}
		matched = append(matched, item)
	}
	if err := rows.Err(); err != nil {
		return webconsole.FleetDevicesResponse{}, repositoryUnavailable(err)
	}

	if scope == webconsole.FleetScopeDevice && !deviceFound {
		return webconsole.FleetDevicesResponse{}, webconsole.ErrFleetDeviceNotFound
	}

	var paged []webconsole.FleetDeviceSummary
	var nextAfter *string
	for _, item := range matched {
		if q.After != "" && item.DeviceID <= q.After {
			continue
		}
		if len(paged) < limit {
			paged = append(paged, item)
		} else {
			last := paged[len(paged)-1].DeviceID
			nextAfter = &last
			break
		}
	}
	if paged == nil {
		paged = []webconsole.FleetDeviceSummary{}
	}
	if err := s.resolveFleetDevicePage(ctx, tx, paged); err != nil {
		return webconsole.FleetDevicesResponse{}, err
	}

	resp := webconsole.FleetDevicesResponse{
		SchemaVersion:    webconsole.FleetDevicesSchemaV1,
		DeploymentID:     s.deploymentID,
		Scope:            scope,
		GroupID:          q.GroupID,
		NetworkSegmentID: q.NetworkSegmentID,
		DeviceID:         q.DeviceID,
		ComponentType:    q.ComponentType,
		EmptyGroup:       (scope == webconsole.FleetScopeGroup || scope == webconsole.FleetScopeSegment) && len(matched) == 0,
		TotalMatching:    len(matched),
		Limit:            limit,
		NextAfter:        nextAfter,
		Metadata:         meta,
		Filters: webconsole.FleetFilterOptions{
			Groups:          sortedKeys(groupSet),
			NetworkSegments: sortedKeys(segmentSet),
			ComponentTypes:  sortedKeys(compTypeSet),
		},
		Devices: paged,
	}
	return resp, nil
}

// resolveFleetDevicePage loads the latest telemetry payload and diagnostic
// summary only for the devices on the selected page.
func (s *PostgresRepository) resolveFleetDevicePage(ctx context.Context, tx *sql.Tx, paged []webconsole.FleetDeviceSummary) error {
	if len(paged) == 0 {
		return nil
	}
	ids := make([]string, 0, len(paged))
	index := make(map[string]int, len(paged))
	for i, item := range paged {
		ids = append(ids, item.DeviceID)
		index[item.DeviceID] = i
	}
	rows, err := tx.QueryContext(ctx, `
SELECT d.device_id, ev.collected_at, ev.payload_bytes,
       COALESCE(dg.diag_count, 0), dg.latest_issued, dlast.status
FROM device_enrollments d
LEFT JOIN LATERAL (
	SELECT collected_at, payload_bytes
	FROM device_evidence
	WHERE deployment_id = d.deployment_id AND device_id = d.device_id
	ORDER BY sequence DESC LIMIT 1
) ev ON true
LEFT JOIN LATERAL (
	SELECT count(*) AS diag_count, max(issued_at) AS latest_issued
	FROM diagnostic_assignments da
	WHERE da.deployment_id = d.deployment_id AND da.device_id = d.device_id
) dg ON true
LEFT JOIN LATERAL (
	SELECT status
	FROM diagnostic_assignments d2
	WHERE d2.deployment_id = d.deployment_id AND d2.device_id = d.device_id
	ORDER BY issued_at DESC, assignment_sequence DESC LIMIT 1
) dlast ON true
WHERE d.deployment_id = $1 AND d.device_id = ANY($2)`, s.deploymentID, ids)
	if err != nil {
		return repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			deviceID         string
			collectedAt      *time.Time
			samplePayload    []byte
			diagCount        int
			latestDiagAt     *time.Time
			latestDiagStatus *string
		)
		if err := rows.Scan(&deviceID, &collectedAt, &samplePayload, &diagCount, &latestDiagAt, &latestDiagStatus); err != nil {
			return repositoryUnavailable(err)
		}
		item := &paged[index[deviceID]]
		item.DiagnosticCount = diagCount
		if collectedAt != nil && len(samplePayload) > 0 {
			item.HasSample = true
			item.LastObservedAt = collectedAt.UTC().Format(time.RFC3339)
			var tel contracts.TelemetryV2
			if err := json.Unmarshal(samplePayload, &tel); err == nil {
				item.FixtureSource = tel.Source != "endpoint"
			}
		}
		if latestDiagAt != nil {
			item.LatestDiagnosticAt = latestDiagAt.UTC().Format(time.RFC3339)
		}
		if latestDiagStatus != nil {
			item.LatestDiagnosticStatus = *latestDiagStatus
		}
	}
	if err := rows.Err(); err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

// FleetDiagnostics returns bounded cursor-paginated diagnostic history across the
// active fleet hierarchy scope, deduplicating duplicate evidence references per
// (device_id, sha256) so evidence counts are never inflated.
func (s *PostgresRepository) FleetDiagnostics(ctx context.Context, q webconsole.FleetDiagnosticsQuery) (webconsole.FleetDiagnosticsResponse, error) {
	if q.DeploymentID != "" && q.DeploymentID != s.deploymentID {
		return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetScopeDenied
	}
	scope := q.Scope
	if scope == "" {
		scope = webconsole.FleetScopeEnterprise
	}
	if err := webconsole.ValidateFleetScope(scope, q.GroupID, q.NetworkSegmentID, q.DeviceID); err != nil {
		return webconsole.FleetDiagnosticsResponse{}, err
	}
	if q.GroupID != "" && !repositoryIDPattern.MatchString(q.GroupID) {
		return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetQueryInvalid
	}
	if q.NetworkSegmentID != "" && !repositoryIDPattern.MatchString(q.NetworkSegmentID) {
		return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetQueryInvalid
	}
	if q.DeviceID != "" && !repositoryIDPattern.MatchString(q.DeviceID) {
		return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetQueryInvalid
	}
	limit := q.Limit
	if limit == 0 {
		limit = webconsole.DefaultFleetPageLimit
	}
	if limit < 1 || limit > webconsole.MaxFleetPageLimit {
		return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetQueryInvalid
	}

	var hasCursor bool
	var cursorIssued time.Time
	var cursorAssignmentID string
	if q.After != "" {
		microsText, aid, ok := strings.Cut(q.After, "|")
		if !ok || !repositoryIDPattern.MatchString(aid) {
			return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetQueryInvalid
		}
		micros, err := strconv.ParseInt(microsText, 10, 64)
		if err != nil || strconv.FormatInt(micros, 10)+"|"+aid != q.After {
			return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetQueryInvalid
		}
		hasCursor = true
		cursorIssued = time.UnixMicro(micros).UTC()
		cursorAssignmentID = aid
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return webconsole.FleetDiagnosticsResponse{}, repositoryUnavailable(err)
	}
	defer tx.Rollback()

	if scope == webconsole.FleetScopeDevice {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT true FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2`,
			s.deploymentID, q.DeviceID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return webconsole.FleetDiagnosticsResponse{}, webconsole.ErrFleetDeviceNotFound
			}
			return webconsole.FleetDiagnosticsResponse{}, repositoryUnavailable(err)
		}
	}

	rows, err := tx.QueryContext(ctx, `
SELECT da.assignment_id, da.device_id, da.probe_id, da.arguments, da.status,
       da.issued_at, da.terminal_at, dr.state, dr.reason,
       ir.inventory, COALESCE(n.name, '')
FROM diagnostic_assignments da
LEFT JOIN diagnostic_results dr
  ON dr.deployment_id = da.deployment_id AND dr.assignment_id = da.assignment_id
LEFT JOIN device_names n ON n.deployment_id = da.deployment_id AND n.device_id = da.device_id
LEFT JOIN LATERAL (
	SELECT inventory
	FROM inventory_revisions
	WHERE deployment_id = da.deployment_id AND device_id = da.device_id
	ORDER BY revision DESC LIMIT 1
) ir ON true
WHERE da.deployment_id = $1
ORDER BY da.issued_at DESC, da.assignment_id DESC`, s.deploymentID)
	if err != nil {
		return webconsole.FleetDiagnosticsResponse{}, repositoryUnavailable(err)
	}
	defer rows.Close()

	var allScoped []fleetDiagRow
	for rows.Next() {
		var (
			assignmentID, deviceID, probeID, status string
			deviceName                              string
			argsRaw, invRaw                         []byte
			issuedAt                                time.Time
			terminalAt                              *time.Time
			resState, resReason                     *string
		)
		if err := rows.Scan(&assignmentID, &deviceID, &probeID, &argsRaw, &status,
			&issuedAt, &terminalAt, &resState, &resReason,
			&invRaw, &deviceName); err != nil {
			return webconsole.FleetDiagnosticsResponse{}, repositoryUnavailable(err)
		}

		var groupID, segmentID string
		if len(invRaw) > 0 {
			var inv contracts.InventoryV2
			if err := json.Unmarshal(invRaw, &inv); err != nil {
				return webconsole.FleetDiagnosticsResponse{}, repositoryUnavailable(err)
			}
			groupID = inv.GroupID
			segmentID = inv.NetworkSegmentID
		}
		summary := webconsole.FleetDeviceSummary{
			DeviceID:         deviceID,
			GroupID:          groupID,
			NetworkSegmentID: segmentID,
		}
		if !deviceMatchesFleetScope(summary, scope, q.GroupID, q.NetworkSegmentID, q.DeviceID) {
			continue
		}

		var args contracts.DiagnosticArgumentsV1
		_ = json.Unmarshal(argsRaw, &args)
		var compID string
		if args.ComponentID != nil {
			compID = *args.ComponentID
		}

		entry := webconsole.FleetDiagnosticEntry{
			AssignmentID:     assignmentID,
			DeviceID:         deviceID,
			DeviceName:       deviceName,
			GroupID:          groupID,
			NetworkSegmentID: segmentID,
			ProbeID:          probeID,
			ComponentID:      compID,
			Status:           status,
			IssuedAt:         issuedAt.UTC().Format(time.RFC3339),
		}
		if terminalAt != nil {
			entry.TerminalAt = terminalAt.UTC().Format(time.RFC3339)
		}
		if resState != nil {
			entry.ResultState = *resState
		}
		if resReason != nil {
			entry.ResultReason = *resReason
		}
		allScoped = append(allScoped, fleetDiagRow{
			issuedAt: issuedAt.UTC(),
			entry:    entry,
		})
	}
	if err := rows.Err(); err != nil {
		return webconsole.FleetDiagnosticsResponse{}, repositoryUnavailable(err)
	}

	var paged []webconsole.FleetDiagnosticEntry
	var nextAfter *string
	for _, r := range allScoped {
		if hasCursor {
			if r.issuedAt.After(cursorIssued) || (r.issuedAt.Equal(cursorIssued) && r.entry.AssignmentID >= cursorAssignmentID) {
				continue
			}
		}
		if len(paged) < limit {
			paged = append(paged, r.entry)
		} else {
			last := paged[len(paged)-1]
			// Find exact issuedAt matching last item for microsecond cursor accuracy.
			var lastIssued time.Time
			for _, x := range allScoped {
				if x.entry.AssignmentID == last.AssignmentID {
					lastIssued = x.issuedAt
					break
				}
			}
			c := strconv.FormatInt(lastIssued.UnixMicro(), 10) + "|" + last.AssignmentID
			nextAfter = &c
			break
		}
	}
	if paged == nil {
		paged = []webconsole.FleetDiagnosticEntry{}
	}
	if err := s.resolveFleetDiagnosticPage(ctx, tx, paged); err != nil {
		return webconsole.FleetDiagnosticsResponse{}, err
	}

	// Compute page-level unique evidence across (device_id, sha256) so two
	// diagnostics citing the identical signed artifact for one device are not double-counted.
	seenPageEvidence := map[string]struct{}{}
	rawPageCount := 0
	for _, entry := range paged {
		rawPageCount += entry.RawEvidenceCount
		for _, ev := range entry.Evidence {
			key := entry.DeviceID + "|" + strings.ToLower(ev.SHA256)
			seenPageEvidence[key] = struct{}{}
		}
	}
	uniquePageCount := len(seenPageEvidence)

	return webconsole.FleetDiagnosticsResponse{
		SchemaVersion:             webconsole.FleetDiagnosticsSchemaV1,
		DeploymentID:              s.deploymentID,
		Scope:                     scope,
		GroupID:                   q.GroupID,
		NetworkSegmentID:          q.NetworkSegmentID,
		DeviceID:                  q.DeviceID,
		EmptyScope:                len(allScoped) == 0,
		TotalAssignments:          len(allScoped),
		Limit:                     limit,
		NextAfter:                 nextAfter,
		RawEvidenceCount:          rawPageCount,
		DeduplicatedEvidenceCount: uniquePageCount,
		DuplicateEvidenceRemoved:  rawPageCount - uniquePageCount,
		Diagnostics:               paged,
	}, nil
}

// resolveFleetDiagnosticPage loads evidence and audit-manifest links only for
// the assignments on the selected page, so paging cost does not scale with the
// whole deployment's diagnostic history.
func (s *PostgresRepository) resolveFleetDiagnosticPage(ctx context.Context, tx *sql.Tx, paged []webconsole.FleetDiagnosticEntry) error {
	if len(paged) == 0 {
		return nil
	}
	ids := make([]string, 0, len(paged))
	devices := make([]string, 0, len(paged))
	for _, e := range paged {
		ids = append(ids, e.AssignmentID)
		devices = append(devices, e.DeviceID)
	}
	evidenceByAssignment := map[string][]byte{}
	evRows, err := tx.QueryContext(ctx, `
SELECT assignment_id, evidence FROM diagnostic_results
WHERE deployment_id = $1 AND assignment_id = ANY($2)`, s.deploymentID, ids)
	if err != nil {
		return repositoryUnavailable(err)
	}
	for evRows.Next() {
		var id string
		var raw []byte
		if err := evRows.Scan(&id, &raw); err != nil {
			evRows.Close()
			return repositoryUnavailable(err)
		}
		evidenceByAssignment[id] = raw
	}
	if err := evRows.Err(); err != nil {
		evRows.Close()
		return repositoryUnavailable(err)
	}
	evRows.Close()

	manifestByDiag := map[string]string{}
	manRows, err := tx.QueryContext(ctx, `
SELECT ae.device_id, ae.source_ref, ae.content, ame.manifest_id
FROM audit_evidence ae
JOIN audit_manifest_evidence ame
  ON ame.deployment_id = ae.deployment_id AND ame.reference_id = ae.evidence_id
WHERE ae.deployment_id = $1 AND ae.kind = 'diagnostic' AND ae.device_id = ANY($2)
ORDER BY ame.manifest_id ASC`, s.deploymentID, devices)
	if err != nil {
		return repositoryUnavailable(err)
	}
	for manRows.Next() {
		var devID, srcRef, manID string
		var content []byte
		if err := manRows.Scan(&devID, &srcRef, &content, &manID); err != nil {
			manRows.Close()
			return repositoryUnavailable(err)
		}
		if srcRef != "" {
			manifestByDiag[devID+"|"+srcRef] = manID
		}
		var dr contracts.DiagnosticResultV1
		if json.Unmarshal(content, &dr) == nil && dr.AssignmentID != "" {
			manifestByDiag[devID+"|"+dr.AssignmentID] = manID
		}
	}
	if err := manRows.Err(); err != nil {
		manRows.Close()
		return repositoryUnavailable(err)
	}
	manRows.Close()

	for i := range paged {
		entry := &paged[i]
		var evList []contracts.DiagnosticEvidenceV1
		if raw := evidenceByAssignment[entry.AssignmentID]; len(raw) > 0 {
			if err := json.Unmarshal(raw, &evList); err != nil {
				return repositoryUnavailable(err)
			}
		}
		// Deduplicate per assignment using lowercase SHA-256 so repeated
		// identical evidence items on one result do not inflate counts.
		seen := map[string]struct{}{}
		refs := make([]webconsole.FleetDiagnosticEvidenceRef, 0, len(evList))
		for _, ev := range evList {
			sha := strings.ToLower(ev.SHA256)
			if _, dup := seen[sha]; dup {
				continue
			}
			seen[sha] = struct{}{}
			refs = append(refs, webconsole.FleetDiagnosticEvidenceRef{
				ReferenceID: ev.ReferenceID,
				SHA256:      sha,
				SizeBytes:   int64(ev.SizeBytes),
			})
		}
		entry.RawEvidenceCount = len(evList)
		entry.DeduplicatedEvidence = len(refs)
		entry.DuplicateEvidenceRemoved = len(evList) - len(refs)
		entry.Evidence = refs
		if mid, ok := manifestByDiag[entry.DeviceID+"|"+entry.AssignmentID]; ok {
			entry.ManifestID = mid
		}
	}
	return nil
}

type fleetDiagRow struct {
	issuedAt time.Time
	entry    webconsole.FleetDiagnosticEntry
}

// FleetCohortTrends runs deduplicated component cohort aggregation and batch
// recommendation evaluation for the console view inside one read snapshot.
func (s *PostgresRepository) FleetCohortTrends(ctx context.Context, req contracts.ComponentCohortsRequestV1) (contracts.ComponentCohortsV1, contracts.ComponentBatchRecommendationsV1, error) {
	cohorts, err := s.AggregateComponentCohorts(ctx, req)
	if err != nil {
		return contracts.ComponentCohortsV1{}, contracts.ComponentBatchRecommendationsV1{}, err
	}
	curSampling, err := s.loadCohortSamplingDevices(ctx, req.WindowStart, req.WindowEnd, req.DeviceIDs)
	if err != nil {
		return contracts.ComponentCohortsV1{}, contracts.ComponentBatchRecommendationsV1{}, err
	}
	var baseSampling []lifecycle.ComponentCohortDeviceInput
	if req.BaselineWindowStart != nil && req.BaselineWindowEnd != nil {
		baseSampling, err = s.loadCohortSamplingDevices(ctx, *req.BaselineWindowStart, *req.BaselineWindowEnd, req.DeviceIDs)
		if err != nil {
			return contracts.ComponentCohortsV1{}, contracts.ComponentBatchRecommendationsV1{}, err
		}
	}
	cov, err := lifecycle.BuildComponentBatchSamplingCoverage(cohorts, req, curSampling, baseSampling)
	if err != nil {
		return contracts.ComponentCohortsV1{}, contracts.ComponentBatchRecommendationsV1{}, err
	}
	batch, err := lifecycle.RecommendComponentBatches(cohorts, cov)
	if err != nil {
		return contracts.ComponentCohortsV1{}, contracts.ComponentBatchRecommendationsV1{}, err
	}
	return cohorts, batch, nil
}

func deviceMatchesFleetScope(item webconsole.FleetDeviceSummary, scope, groupID, segmentID, deviceID string) bool {
	switch scope {
	case webconsole.FleetScopeGroup:
		if item.GroupID != groupID {
			return false
		}
	case webconsole.FleetScopeSegment:
		if item.NetworkSegmentID != segmentID {
			return false
		}
	case webconsole.FleetScopeDevice:
		if item.DeviceID != deviceID {
			return false
		}
	}
	if groupID != "" && item.GroupID != groupID {
		return false
	}
	if segmentID != "" && item.NetworkSegmentID != segmentID {
		return false
	}
	if deviceID != "" && item.DeviceID != deviceID {
		return false
	}
	return true
}

func deviceHasComponentType(item webconsole.FleetDeviceSummary, componentType string) bool {
	for _, c := range item.Components {
		if c.Type == componentType {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if out == nil {
		return []string{}
	}
	return out
}

func (s *DeviceStateService) fleetDevices(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	q, err := parseFleetAPIQuery(r, s.repository.deploymentID, true)
	if err != nil {
		writeFleetAPIError(w, err)
		return
	}
	resp, err := s.repository.FleetDevices(r.Context(), webconsole.FleetDevicesQuery{
		DeploymentID:     s.repository.deploymentID,
		Scope:            q.Get("scope"),
		GroupID:          q.Get("group_id"),
		NetworkSegmentID: q.Get("network_segment_id"),
		DeviceID:         q.Get("device_id"),
		ComponentType:    q.Get("component_type"),
		After:            q.Get("after"),
		Limit:            parseOptionalIntQuery(q.Get("limit")),
	})
	if err != nil {
		writeFleetAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *DeviceStateService) fleetDiagnostics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	q, err := parseFleetAPIQuery(r, s.repository.deploymentID, false)
	if err != nil {
		writeFleetAPIError(w, err)
		return
	}
	resp, err := s.repository.FleetDiagnostics(r.Context(), webconsole.FleetDiagnosticsQuery{
		DeploymentID:     s.repository.deploymentID,
		Scope:            q.Get("scope"),
		GroupID:          q.Get("group_id"),
		NetworkSegmentID: q.Get("network_segment_id"),
		DeviceID:         q.Get("device_id"),
		After:            q.Get("after"),
		Limit:            parseOptionalIntQuery(q.Get("limit")),
	})
	if err != nil {
		writeFleetAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func parseFleetAPIQuery(r *http.Request, deploymentID string, allowComponentType bool) (url.Values, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, webconsole.ErrFleetQueryInvalid
	}
	for key, values := range query {
		if len(values) != 1 {
			return nil, webconsole.ErrFleetQueryInvalid
		}
		v := values[0]
		switch key {
		case "deployment_id":
			if !repositoryIDPattern.MatchString(v) {
				return nil, webconsole.ErrFleetQueryInvalid
			}
			if v != deploymentID {
				return nil, webconsole.ErrFleetScopeDenied
			}
		case "scope", "group_id", "network_segment_id", "device_id", "after":
		case "component_type":
			if !allowComponentType {
				return nil, webconsole.ErrFleetQueryInvalid
			}
		case "limit":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > webconsole.MaxFleetPageLimit {
				return nil, webconsole.ErrFleetQueryInvalid
			}
		default:
			return nil, webconsole.ErrFleetQueryInvalid
		}
	}
	return query, nil
}

func parseOptionalIntQuery(raw string) int {
	if raw == "" {
		return 0
	}
	n, _ := strconv.Atoi(raw)
	return n
}

func writeFleetAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, webconsole.ErrFleetScopeDenied):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, webconsole.ErrFleetQueryInvalid):
		http.Error(w, "invalid fleet query", http.StatusBadRequest)
	case errors.Is(err, webconsole.ErrFleetDeviceNotFound):
		http.Error(w, "device not found", http.StatusNotFound)
	default:
		http.Error(w, "fleet read failed", http.StatusServiceUnavailable)
	}
}
