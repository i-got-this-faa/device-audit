package controller

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func compareComponentID(a, b contracts.ComponentV2) int { return strings.Compare(a.ID, b.ID) }

// endpointComponents returns the components a signed endpoint report
// asserts, sorted by ID. Fixtures, empty collections and repeated IDs assert
// nothing: telemetry permits repeated IDs, but inventory needs unambiguous ones.
func endpointComponents(t contracts.TelemetryV2) ([]contracts.ComponentV2, bool) {
	components := slices.Clone(t.Inventory.Components)
	if t.Source != "endpoint" || len(components) == 0 || !slices.Contains(contracts.ControllerCapabilities(), contracts.CapabilityComponentPartNumber) {
		return nil, false
	}
	slices.SortFunc(components, compareComponentID)
	for i := 1; i < len(components); i++ {
		if components[i].ID == components[i-1].ID {
			return nil, false
		}
	}
	return components, true
}

// The enrollment row serializes these reads with both admin edits and ingest.
// Compare with the device's last assertion, but inherit the latest metadata.
// backfill marks a pre-upgrade report, which has no earlier endpoint
// observation to compare an administrator's components against.
func (s *PostgresRepository) recordEndpointInventory(ctx context.Context, tx *sql.Tx, t contracts.TelemetryV2, received time.Time, enrollment []byte, digest string, sequence uint64, backfill bool) error {
	if !endpointInventoryReported(t) {
		return nil
	}
	components, ok := endpointComponents(t)
	if !ok && len(t.Inventory.Components) != 0 {
		return nil
	}
	latest, err := optionalInventoryRecord(tx.QueryRowContext(ctx, `SELECT `+inventoryRecordColumns+`
		FROM inventory_revisions WHERE deployment_id=$1 AND device_id=$2
		ORDER BY revision DESC LIMIT 1`, s.deploymentID, t.DeviceID))
	if err != nil {
		return err
	}

	report := endpointInventoryReport(s.deploymentID, sequence, enrollment, t, received)
	var administrator *contracts.InventoryRecordV1
	i := t.Inventory
	if i.Manufacturer != "" || i.Model != "" || i.HardwareClass != "" || i.ManufactureYear != 0 {
		administrator = latest
		if latest != nil && !latest.AssertsHardware() {
			// An endpoint revision or group move may carry values an
			// administrator asserted earlier. Those still win over the report.
			administrator, err = optionalInventoryRecord(tx.QueryRowContext(ctx, `SELECT `+inventoryRecordColumns+`
			FROM inventory_revisions WHERE deployment_id=$1 AND device_id=$2 AND actor_issuer<>$3
			AND source_reference NOT LIKE 'group-assignment:%'
			ORDER BY revision DESC LIMIT 1`, s.deploymentID, t.DeviceID, contracts.EndpointInventoryActorIssuer))
			if err != nil {
				return err
			}
		}

	} else {
		// Component-only samples assert no changes to the chassis or membership.
		// Compare with the last endpoint assertion so repeated readings cannot
		// undo a correction, but a replacement can supersede it.
		changed, err := s.componentChange(ctx, tx, latest, &report, components, backfill)
		if err != nil || !changed {
			return err
		}
		report.SourceReference = "evidence:" + digest
		if latest != nil {
			report.Inventory = latest.Inventory
		}
		report.Inventory.Components = components
	}
	record, ok := endpointInventoryRevision(latest, administrator, report)
	if !ok {
		return nil
	}
	return insertInventoryRevision(ctx, tx, record, enrollment)
}

func (s *PostgresRepository) componentChange(ctx context.Context, tx *sql.Tx, latest *contracts.InventoryRecordV1, report *contracts.InventoryRecordV1, components []contracts.ComponentV2, backfill bool) (bool, error) {
	var prior []byte
	var previousObserved sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(corrected_endpoint_components,
		(SELECT inventory->'components' FROM inventory_revisions
		 WHERE deployment_id=$1 AND device_id=$2 AND actor_issuer=$3 ORDER BY revision DESC LIMIT 1)),
		(SELECT max(observed_at) FROM inventory_revisions WHERE deployment_id=$1 AND device_id=$2)
		FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, report.DeviceID, contracts.EndpointInventoryActorIssuer).Scan(&prior, &previousObserved)
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	if prior != nil {
		var previous []contracts.ComponentV2
		if err := json.Unmarshal(prior, &previous); err != nil {
			return false, repositoryUnavailable(err)
		}
		slices.SortFunc(previous, compareComponentID)
		if slices.Equal(previous, components) {
			return false, nil
		}
	}
	// Do not let delayed backfill undo an administrator's newer correction.
	admin := latest != nil && latest.AssertsHardware()
	keep := admin && latest.RecordedAt.After(report.RecordedAt)
	if admin && !keep && backfill && len(latest.Inventory.Components) > 0 {
		// Before WP16 only administrators wrote components after enrollment.
		// Keep the correction unless the hardware changed after it: the device
		// then reported something other than what it reported before the edit.
		before, found, err := s.endpointComponentsBefore(ctx, tx, report.DeviceID, latest.RecordedAt)
		if err != nil {
			return false, err
		}
		keep = found && slices.Equal(before, components)
	}
	if keep {
		raw, err := json.Marshal(components)
		if err != nil {
			return false, ErrInventoryInvalid
		}
		_, err = tx.ExecContext(ctx, `UPDATE device_enrollments SET corrected_endpoint_components=$3
		WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, report.DeviceID, string(raw))
		if err != nil {
			return false, repositoryUnavailable(err)
		}
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_enrollments SET corrected_endpoint_components=NULL
		WHERE deployment_id=$1 AND device_id=$2 AND corrected_endpoint_components IS NOT NULL`, s.deploymentID, report.DeviceID); err != nil {
		return false, repositoryUnavailable(err)
	}

	// An administrator may backdate a revision. Keep a replacement visible
	// in point-in-time joins even when the endpoint clock lags.
	if report.ObservedAt.Before(previousObserved.Time) {
		report.ObservedAt = previousObserved.Time
	}
	return true, nil
}

// endpointComponentsBefore returns the components of the newest usable
// endpoint report collected at or before cutoff. It reads at most 64 rows so
// a long fixture or empty-collection stretch cannot stall the upgrade.
func (s *PostgresRepository) endpointComponentsBefore(ctx context.Context, tx *sql.Tx, device string, cutoff time.Time) ([]contracts.ComponentV2, bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT payload_bytes FROM device_evidence
		WHERE deployment_id=$1 AND device_id=$2 AND collected_at <= $3
		ORDER BY collected_at DESC, sequence DESC LIMIT 64`, s.deploymentID, device, cutoff)
	if err != nil {
		return nil, false, repositoryUnavailable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, false, repositoryUnavailable(err)
		}
		var t contracts.TelemetryV2
		if err := json.Unmarshal(raw, &t); err != nil {
			return nil, false, repositoryUnavailable(err)
		}
		if components, ok := endpointComponents(t); ok {
			return components, true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, repositoryUnavailable(err)
	}
	return nil, false, nil
}

// BackfillEndpointInventory drains the finite upgrade queue one enrollment at
// a time. A restart resumes at the first uncommitted device.
func (s *PostgresRepository) BackfillEndpointInventory(ctx context.Context) error {
	for {
		more, err := s.backfillInventoryDevice(ctx)
		if !more || err != nil {
			return err
		}
	}
}

func (s *PostgresRepository) backfillInventoryDevice(ctx context.Context) (bool, error) {
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var device string
	var enrollment []byte
	var through int64
	err = tx.QueryRowContext(ctx, `SELECT device_id,request_sha256,inventory_backfill_through FROM device_enrollments
		WHERE deployment_id=$1 AND inventory_backfill_through IS NOT NULL ORDER BY device_id LIMIT 1 FOR UPDATE`, s.deploymentID).Scan(&device, &enrollment, &through)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	// Bound fixture-only histories too. Keep the lock for at most one page.
	const pageSize = 16
	rows, err := tx.QueryContext(ctx, `SELECT sequence,payload_bytes,encode(request_sha256,'hex'),received_at FROM device_evidence
		WHERE deployment_id=$1 AND device_id=$2 AND sequence <= $3 ORDER BY sequence DESC LIMIT $4`, s.deploymentID, device, through, pageSize)
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	defer rows.Close()
	var next *int64
	for n := 1; rows.Next(); n++ {
		var raw []byte
		var digest string
		var received time.Time
		var seq int64
		if err := rows.Scan(&seq, &raw, &digest, &received); err != nil {
			return false, repositoryUnavailable(err)
		}
		var t contracts.TelemetryV2
		if err := json.Unmarshal(raw, &t); err != nil {
			return false, repositoryUnavailable(err)
		}
		if t.DeviceID != device {
			return false, ErrInventoryInvalid
		}
		// The newest report that asserts components decides; an empty or
		// ambiguous endpoint report must not end the search.
		if _, ok := endpointComponents(t); ok {
			if err := rows.Close(); err != nil {
				return false, repositoryUnavailable(err)
			}
			if err := s.recordEndpointInventory(ctx, tx, t, received, enrollment, digest, uint64(seq), true); err != nil {
				return false, err
			}
			break
		}
		if n == pageSize && seq > int64(contracts.FirstEvidenceSequenceV1) {
			before := seq - 1
			next = &before
		}
	}
	if err := rows.Err(); err != nil {
		return false, repositoryUnavailable(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE device_enrollments SET inventory_backfill_through=$3 WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, device, next); err != nil {
		return false, repositoryUnavailable(err)
	}
	return true, repositoryCommit(tx)
}

// endpointInventoryReported reports whether a sample carries the endpoint's
// own hardware report. Samples between inventory reads carry no components
// and no hardware fields. Fixture telemetry never becomes trusted inventory.
func endpointInventoryReported(telemetry contracts.TelemetryV2) bool {
	i := telemetry.Inventory
	return telemetry.Source == "endpoint" && (len(i.Components) > 0 || i.Manufacturer != "" || i.Model != "" ||
		i.ManufactureYear != 0 || i.HardwareClass != "")
}

// endpointInventoryReport is the endpoint-authored record that a newly
// accepted sample proposes, before it is merged with the latest revision.
// The observation time is the sample's collection time, never after receipt.
func endpointInventoryReport(deploymentID string, sequence uint64, enrollmentDigest []byte, telemetry contracts.TelemetryV2, receivedAt time.Time) contracts.InventoryRecordV1 {
	recorded := receivedAt.UTC().Truncate(time.Microsecond)
	observed := telemetry.CollectedAt.UTC().Truncate(time.Microsecond)
	if observed.After(recorded) {
		observed = recorded
	}
	return contracts.InventoryRecordV1{
		SchemaVersion: contracts.InventoryRecordV1Version, DeploymentID: deploymentID, DeviceID: telemetry.DeviceID,
		ObservedAt: observed, RecordedAt: recorded, SourceReference: "evidence:" + strconv.FormatUint(sequence, 10),
		EnrollmentSHA256: hex.EncodeToString(enrollmentDigest), ActorIssuer: contracts.EndpointInventoryActorIssuer,
		ActorSubject: telemetry.DeviceID, Inventory: telemetry.Inventory,
	}
}

// endpointInventoryRevision decides whether report, from
// endpointInventoryReport, appends a revision after latest. latest is the
// device's highest revision and administrator its highest revision not
// authored by the endpoint; either is nil when there is none. It returns
// false when the report was collected before latest was observed (unless
// latest is a group-only revision), when the merge changes nothing, or when
// the merged record is invalid. A stale report
// would sort behind latest in the point-in-time joins while superseding it by
// revision number.
func endpointInventoryRevision(latest, administrator *contracts.InventoryRecordV1, report contracts.InventoryRecordV1) (contracts.InventoryRecordV1, bool) {
	report.Revision = 1
	if latest != nil {
		if report.ObservedAt.Before(latest.ObservedAt) {
			// Only a revision that holds hardware makes an older report stale.
			// A group-only one observed none, so the report still fills the
			// inventory, dated with that revision to keep point-in-time order.
			if !groupOnly(*latest) {
				return contracts.InventoryRecordV1{}, false
			}
			report.ObservedAt = latest.ObservedAt
		}
		report.Revision = latest.Revision + 1
	}
	report.Inventory = mergeEndpointInventory(latest, administrator, report.Inventory)
	if latest != nil && sameInventory(report.Inventory, latest.Inventory) {
		return contracts.InventoryRecordV1{}, false
	}
	if report.Validate() != nil {
		return contracts.InventoryRecordV1{}, false
	}
	return report, true
}

// groupOnly reports whether r is a group move on a device with no hardware
// inventory yet.
func groupOnly(r contracts.InventoryRecordV1) bool {
	i := r.Inventory
	return contracts.IsGroupAssignmentSource(r.SourceReference) && i.Manufacturer == "" && i.Model == "" &&
		i.HardwareClass == "" && i.ManufactureYear == 0 && len(i.Components) == 0
}

// mergeEndpointInventory applies an endpoint hardware report. The report
// supplies maker, model, manufacture year, hardware class and components.
// Group, network segment and acquisition year always come from latest.
// Without an administrator revision the report replaces the hardware fields
// and components. Otherwise every value the administrator set stays: the
// report only fills hardware fields that are empty there, and the components
// only when that list is empty. Looking past the latest revision keeps an
// administrator assertion that an endpoint revision carried forward.
func mergeEndpointInventory(latest, administrator *contracts.InventoryRecordV1, report contracts.InventoryV2) contracts.InventoryV2 {
	merged := contracts.InventoryV2{Components: report.Components, Manufacturer: report.Manufacturer, Model: report.Model,
		ManufactureYear: report.ManufactureYear, HardwareClass: report.HardwareClass}
	if administrator != nil {
		asserted := administrator.Inventory
		merged.Manufacturer = cmp.Or(asserted.Manufacturer, report.Manufacturer)
		merged.Model = cmp.Or(asserted.Model, report.Model)
		merged.ManufactureYear = cmp.Or(asserted.ManufactureYear, report.ManufactureYear)
		merged.HardwareClass = cmp.Or(asserted.HardwareClass, report.HardwareClass)
		if len(asserted.Components) > 0 {
			merged.Components = asserted.Components
		}
	}
	if latest != nil {
		current := latest.Inventory
		merged.GroupID, merged.NetworkSegmentID, merged.AcquisitionYear = current.GroupID, current.NetworkSegmentID, current.AcquisitionYear
	}
	return merged
}

// sameInventory compares inventories with components in ID order, so a report
// that only enumerates the same components in another order changes nothing.
func sameInventory(a, b contracts.InventoryV2) bool {
	return a.GroupID == b.GroupID && a.NetworkSegmentID == b.NetworkSegmentID && a.Manufacturer == b.Manufacturer &&
		a.Model == b.Model && a.ManufactureYear == b.ManufactureYear && a.HardwareClass == b.HardwareClass &&
		a.AcquisitionYear == b.AcquisitionYear && slices.Equal(sortedComponents(a.Components), sortedComponents(b.Components))
}

func sortedComponents(components []contracts.ComponentV2) []contracts.ComponentV2 {
	return slices.SortedStableFunc(slices.Values(components), func(x, y contracts.ComponentV2) int {
		return cmp.Or(cmp.Compare(x.ID, y.ID), cmp.Compare(x.Type, y.Type), cmp.Compare(x.Model, y.Model),
			cmp.Compare(x.Manufacturer, y.Manufacturer), cmp.Compare(x.ManufactureYear, y.ManufactureYear))
	})
}
