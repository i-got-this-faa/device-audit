package controller

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

var (
	ErrAlertInvalid         = errors.New("invalid alert query")
	ErrAlertAlreadyResolved = errors.New("alert is already resolved")
)

// AlertListFilter constrains GET /console/api/alerts.
type AlertListFilter struct {
	State      string // open, unacknowledged, acknowledged, resolved, all
	Severity   contracts.AlertSeverityV1
	Kind       contracts.AlertKindV1
	DeviceID   string
	IncludeOps bool
	AfterID    int64
	Limit      int
}

type desiredAlert struct {
	Kind      contracts.AlertKindV1
	Severity  contracts.AlertSeverityV1
	Component *string
	Summary   string
}

type openAlertRow struct {
	ID             int64
	Kind           contracts.AlertKindV1
	Severity       contracts.AlertSeverityV1
	DeviceID       *string
	Component      *string
	Summary        string
	OpenedAt       time.Time
	LastSeenAt     time.Time
	ClearStreak    int
	AcknowledgedAt *time.Time
}

type alertKey struct {
	kind      contracts.AlertKindV1
	component string
}

func keyForAlert(kind contracts.AlertKindV1, component *string) alertKey {
	if component == nil {
		return alertKey{kind: kind}
	}
	return alertKey{kind: kind, component: *component}
}

func alertStateFromTimes(ackedAt, resolvedAt *time.Time) contracts.AlertStateV1 {
	switch {
	case resolvedAt != nil:
		return contracts.AlertStateResolved
	case ackedAt != nil:
		return contracts.AlertStateAcknowledged
	default:
		return contracts.AlertStateOpen
	}
}

func formatNotificationCursor(id int64) string {
	return strconv.FormatInt(id, 10)
}

func parseNotificationCursor(raw string) (int64, error) {
	idVal, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || idVal < 0 || strconv.FormatInt(idVal, 10) != raw {
		return 0, ErrAlertInvalid
	}
	return idVal, nil
}

// ListAlerts returns a cursor-paginated page of alerts plus role-scoped open counts.
func (s *PostgresRepository) ListAlerts(ctx context.Context, filter AlertListFilter) (contracts.AlertPageV1, error) {
	state := filter.State
	if state == "" {
		state = "open"
	}
	switch state {
	case "open", "unacknowledged", "acknowledged", "resolved", "all":
	default:
		return contracts.AlertPageV1{}, ErrAlertInvalid
	}
	if filter.Severity != "" && !filter.Severity.Valid() {
		return contracts.AlertPageV1{}, ErrAlertInvalid
	}
	if filter.Kind != "" && !filter.Kind.Valid() {
		return contracts.AlertPageV1{}, ErrAlertInvalid
	}
	if filter.DeviceID != "" && !repositoryIDPattern.MatchString(filter.DeviceID) {
		return contracts.AlertPageV1{}, ErrAlertInvalid
	}
	if filter.AfterID < 0 {
		return contracts.AlertPageV1{}, ErrAlertInvalid
	}
	limit := filter.Limit
	if limit == 0 {
		limit = contracts.AlertPageDefaultV1
	}
	if limit < 1 || limit > contracts.AlertPageMaxV1 {
		return contracts.AlertPageV1{}, ErrAlertInvalid
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return contracts.AlertPageV1{}, repositoryUnavailable(err)
	}
	defer tx.Rollback()

	page := contracts.AlertPageV1{
		SchemaVersion: contracts.AlertsPageV1Version,
		DeploymentID:  s.deploymentID,
		Limit:         limit,
		Alerts:        []contracts.AlertV1{},
	}

	countQuery := `SELECT
		count(*) FILTER (WHERE resolved_at IS NULL),
		count(*) FILTER (WHERE resolved_at IS NULL AND acknowledged_at IS NULL),
		count(*) FILTER (WHERE resolved_at IS NULL AND severity = 'critical')
		FROM alerts
		WHERE deployment_id = $1 AND ($2::boolean OR kind <> $3)`
	if err := tx.QueryRowContext(ctx, countQuery, s.deploymentID, filter.IncludeOps, string(contracts.AlertKindControllerOps)).
		Scan(&page.OpenCount, &page.UnacknowledgedCount, &page.CriticalCount); err != nil {
		return contracts.AlertPageV1{}, repositoryUnavailable(err)
	}

	args := []any{s.deploymentID}
	where := []string{"a.deployment_id = $1"}
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if !filter.IncludeOps {
		where = append(where, "a.kind <> "+addArg(string(contracts.AlertKindControllerOps)))
	}
	switch state {
	case "open":
		where = append(where, "a.resolved_at IS NULL")
	case "unacknowledged":
		where = append(where, "a.resolved_at IS NULL AND a.acknowledged_at IS NULL")
	case "acknowledged":
		where = append(where, "a.resolved_at IS NULL AND a.acknowledged_at IS NOT NULL")
	case "resolved":
		where = append(where, "a.resolved_at IS NOT NULL")
	}
	if filter.Severity != "" {
		where = append(where, "a.severity = "+addArg(string(filter.Severity)))
	}
	if filter.Kind != "" {
		where = append(where, "a.kind = "+addArg(string(filter.Kind)))
	}
	if filter.DeviceID != "" {
		where = append(where, "a.device_id = "+addArg(filter.DeviceID))
	}
	if filter.AfterID > 0 {
		where = append(where, "a.id < "+addArg(filter.AfterID))
	}
	limitParam := addArg(limit + 1)

	query := `SELECT a.id, a.kind, a.severity, a.device_id, n.name, a.component, a.summary,
		a.opened_at, a.last_seen_at, a.acknowledged_by_subject, a.acknowledged_at, a.resolved_at
		FROM alerts a
		LEFT JOIN device_names n ON n.deployment_id = a.deployment_id AND n.device_id = a.device_id
		WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY a.id DESC
		LIMIT ` + limitParam

	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return contracts.AlertPageV1{}, repositoryUnavailable(err)
	}
	defer rows.Close()

	for rows.Next() {
		item, err := scanAlertRow(rows)
		if err != nil {
			return contracts.AlertPageV1{}, repositoryUnavailable(err)
		}
		page.Alerts = append(page.Alerts, item)
	}
	if err := rows.Err(); err != nil {
		return contracts.AlertPageV1{}, repositoryUnavailable(err)
	}
	if len(page.Alerts) > limit {
		page.Alerts = page.Alerts[:limit]
		next := strconv.FormatInt(page.Alerts[limit-1].ID, 10)
		page.NextAfter = &next
	}
	return page, nil
}

func scanAlertRow(scanner interface{ Scan(...any) error }) (contracts.AlertV1, error) {
	var (
		id         int64
		kind       string
		severity   string
		deviceID   sql.NullString
		deviceName sql.NullString
		component  sql.NullString
		summary    string
		openedAt   time.Time
		lastSeenAt time.Time
		ackedBy    sql.NullString
		ackedAt    sql.NullTime
		resolvedAt sql.NullTime
	)
	if err := scanner.Scan(&id, &kind, &severity, &deviceID, &deviceName, &component, &summary,
		&openedAt, &lastSeenAt, &ackedBy, &ackedAt, &resolvedAt); err != nil {
		return contracts.AlertV1{}, err
	}
	item := contracts.AlertV1{
		ID:         id,
		Kind:       contracts.AlertKindV1(kind),
		Severity:   contracts.AlertSeverityV1(severity),
		Summary:    summary,
		OpenedAt:   openedAt.UTC(),
		LastSeenAt: lastSeenAt.UTC(),
	}
	if deviceID.Valid {
		v := deviceID.String
		item.DeviceID = &v
	}
	if deviceName.Valid {
		v := deviceName.String
		item.DeviceName = &v
	}
	if component.Valid {
		v := component.String
		item.Component = &v
	}
	if ackedBy.Valid {
		v := ackedBy.String
		item.AcknowledgedBy = &v
	}
	if ackedAt.Valid {
		t := ackedAt.Time.UTC()
		item.AcknowledgedAt = &t
	}
	if resolvedAt.Valid {
		t := resolvedAt.Time.UTC()
		item.ResolvedAt = &t
	}
	item.State = alertStateFromTimes(item.AcknowledgedAt, item.ResolvedAt)
	return item, nil
}

// AcknowledgeAlert records administrator acknowledgement of an open alert and
// emits a single acknowledged notification event without user identity fields.
// Repeating acknowledgement on an already-acknowledged open alert is idempotent.
func (s *PostgresRepository) AcknowledgeAlert(ctx context.Context, alertID int64, issuer, subject string) (contracts.AlertV1, error) {
	if alertID <= 0 || strings.TrimSpace(issuer) == "" || strings.TrimSpace(subject) == "" {
		return contracts.AlertV1{}, ErrAlertInvalid
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return contracts.AlertV1{}, err
	}
	defer tx.Rollback()

	var (
		id         int64
		kind       string
		severity   string
		deviceID   sql.NullString
		component  sql.NullString
		summary    string
		openedAt   time.Time
		lastSeenAt time.Time
		ackedBy    sql.NullString
		ackedAt    sql.NullTime
		resolvedAt sql.NullTime
	)
	err = tx.QueryRowContext(ctx, `SELECT id, kind, severity, device_id, component, summary,
		opened_at, last_seen_at, acknowledged_by_subject, acknowledged_at, resolved_at
		FROM alerts
		WHERE deployment_id = $1 AND id = $2
		FOR UPDATE`, s.deploymentID, alertID).
		Scan(&id, &kind, &severity, &deviceID, &component, &summary, &openedAt, &lastSeenAt, &ackedBy, &ackedAt, &resolvedAt)
	if err != nil {
		return contracts.AlertV1{}, repositoryReadError(err)
	}
	if resolvedAt.Valid {
		return contracts.AlertV1{}, ErrAlertAlreadyResolved
	}

	now := s.now().UTC().Truncate(time.Microsecond)
	if now.Before(openedAt.UTC()) {
		now = openedAt.UTC()
	}

	if !ackedAt.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE alerts
			SET acknowledged_by_issuer = $3, acknowledged_by_subject = $4, acknowledged_at = $5
			WHERE deployment_id = $1 AND id = $2 AND resolved_at IS NULL AND acknowledged_at IS NULL`,
			s.deploymentID, alertID, issuer, subject, now); err != nil {
			return contracts.AlertV1{}, repositoryUnavailable(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_events
			(deployment_id, alert_id, event_type, kind, severity, device_id, component, summary, opened_at, acknowledged_at, resolved_at, occurred_at)
			VALUES ($1, $2, 'acknowledged', $3, $4, $5, $6, $7, $8, $9, NULL, $10)`,
			s.deploymentID, alertID, kind, severity, deviceID, component, summary, openedAt, now, now); err != nil {
			return contracts.AlertV1{}, repositoryUnavailable(err)
		}
		ackedBy = sql.NullString{String: subject, Valid: true}
		ackedAt = sql.NullTime{Time: now, Valid: true}
	}

	var deviceName sql.NullString
	if deviceID.Valid {
		if err := tx.QueryRowContext(ctx, `SELECT name FROM device_names WHERE deployment_id = $1 AND device_id = $2`,
			s.deploymentID, deviceID.String).Scan(&deviceName); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return contracts.AlertV1{}, repositoryUnavailable(err)
		}
	}

	if err := repositoryCommit(tx); err != nil {
		return contracts.AlertV1{}, err
	}

	item := contracts.AlertV1{
		ID:         id,
		Kind:       contracts.AlertKindV1(kind),
		Severity:   contracts.AlertSeverityV1(severity),
		State:      contracts.AlertStateAcknowledged,
		Summary:    summary,
		OpenedAt:   openedAt.UTC(),
		LastSeenAt: lastSeenAt.UTC(),
	}
	if deviceID.Valid {
		v := deviceID.String
		item.DeviceID = &v
	}
	if deviceName.Valid {
		v := deviceName.String
		item.DeviceName = &v
	}
	if component.Valid {
		v := component.String
		item.Component = &v
	}
	if ackedBy.Valid {
		v := ackedBy.String
		item.AcknowledgedBy = &v
	}
	if ackedAt.Valid {
		t := ackedAt.Time.UTC()
		item.AcknowledgedAt = &t
	}
	return item, nil
}

// ListNotifications reads ordered alert lifecycle events after cursor. Because
// alert_events assigns monotonic per-deployment IDs under a row lock held until
// commit, transactions commit strictly in ID order and a poller never skips a
// late commit or sees duplicate events.
func (s *PostgresRepository) ListNotifications(ctx context.Context, afterRaw string, limit int) (contracts.NotificationPageV1, error) {
	var afterID int64
	if afterRaw != "" {
		var err error
		afterID, err = parseNotificationCursor(afterRaw)
		if err != nil {
			return contracts.NotificationPageV1{}, err
		}
	}
	if limit == 0 {
		limit = contracts.AlertPageDefaultV1
	}
	if limit < 1 || limit > contracts.AlertPageMaxV1 {
		return contracts.NotificationPageV1{}, ErrAlertInvalid
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return contracts.NotificationPageV1{}, repositoryUnavailable(err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `SELECT e.id, e.event_type, e.occurred_at, e.alert_id,
		e.kind, e.severity, e.device_id, n.name, e.component, e.summary,
		e.opened_at, e.acknowledged_at, e.resolved_at
		FROM alert_events e
		LEFT JOIN device_names n ON n.deployment_id = e.deployment_id AND n.device_id = e.device_id
		WHERE e.deployment_id = $1
		  AND e.id > $2
		ORDER BY e.id ASC
		LIMIT $3`,
		s.deploymentID, afterID, limit+1)
	if err != nil {
		return contracts.NotificationPageV1{}, repositoryUnavailable(err)
	}
	defer rows.Close()

	page := contracts.NotificationPageV1{
		SchemaVersion: contracts.NotificationsV1Version,
		DeploymentID:  s.deploymentID,
		Cursor:        afterRaw,
		Limit:         limit,
		Events:        []contracts.NotificationEventV1{},
	}
	for rows.Next() {
		var (
			id         int64
			eventType  string
			occurredAt time.Time
			alertID    int64
			kind       string
			severity   string
			deviceID   sql.NullString
			deviceName sql.NullString
			component  sql.NullString
			summary    string
			openedAt   time.Time
			ackedAt    sql.NullTime
			resolvedAt sql.NullTime
		)
		if err := rows.Scan(&id, &eventType, &occurredAt, &alertID, &kind, &severity,
			&deviceID, &deviceName, &component, &summary, &openedAt, &ackedAt, &resolvedAt); err != nil {
			return contracts.NotificationPageV1{}, repositoryUnavailable(err)
		}
		ev := contracts.NotificationEventV1{
			ID:         id,
			Cursor:     formatNotificationCursor(id),
			EventType:  contracts.AlertEventTypeV1(eventType),
			OccurredAt: occurredAt.UTC(),
			AlertID:    alertID,
			Kind:       contracts.AlertKindV1(kind),
			Severity:   contracts.AlertSeverityV1(severity),
			Summary:    summary,
			OpenedAt:   openedAt.UTC(),
		}
		if deviceID.Valid {
			v := deviceID.String
			ev.DeviceID = &v
		}
		if deviceName.Valid {
			v := deviceName.String
			ev.DeviceName = &v
		}
		if component.Valid {
			v := component.String
			ev.Component = &v
		}
		if ackedAt.Valid {
			t := ackedAt.Time.UTC()
			ev.AcknowledgedAt = &t
		}
		if resolvedAt.Valid {
			t := resolvedAt.Time.UTC()
			ev.ResolvedAt = &t
		}
		page.Events = append(page.Events, ev)
	}
	if err := rows.Err(); err != nil {
		return contracts.NotificationPageV1{}, repositoryUnavailable(err)
	}
	if len(page.Events) > limit {
		page.Events = page.Events[:limit]
		page.HasMore = true
	}
	if len(page.Events) > 0 {
		page.Cursor = page.Events[len(page.Events)-1].Cursor
	}
	return page, nil
}

// reconcileScopedAlerts opens, refreshes and resolves evaluator-managed alerts
// within one scope (a single deviceID, or fleet-wide when deviceID is nil).
// Normal clearing requires two consecutive clear passes (clear_streak >= 1) so
// transient flickers do not flap; permanent revocation sets immediateResolve.
func (s *PostgresRepository) reconcileScopedAlerts(
	ctx context.Context,
	now time.Time,
	deviceID *string,
	managedKinds []contracts.AlertKindV1,
	desired []desiredAlert,
	immediateResolve bool,
) (opened, refreshed, resolved int, err error) {
	if len(managedKinds) == 0 {
		return 0, 0, 0, nil
	}
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	defer tx.Rollback()

	kindStrings := make([]string, len(managedKinds))
	for i, k := range managedKinds {
		kindStrings[i] = string(k)
	}

	var rows *sql.Rows
	if deviceID != nil {
		rows, err = tx.QueryContext(ctx, `SELECT id, kind, severity, device_id, component, summary,
			opened_at, last_seen_at, clear_streak, acknowledged_at
			FROM alerts
			WHERE deployment_id = $1 AND device_id = $2 AND kind = ANY($3) AND resolved_at IS NULL
			ORDER BY id ASC
			FOR UPDATE`, s.deploymentID, *deviceID, kindStrings)
	} else {
		rows, err = tx.QueryContext(ctx, `SELECT id, kind, severity, device_id, component, summary,
			opened_at, last_seen_at, clear_streak, acknowledged_at
			FROM alerts
			WHERE deployment_id = $1 AND device_id IS NULL AND kind = ANY($2) AND resolved_at IS NULL
			ORDER BY id ASC
			FOR UPDATE`, s.deploymentID, kindStrings)
	}
	if err != nil {
		return 0, 0, 0, repositoryUnavailable(err)
	}

	existingByKey := map[alertKey]openAlertRow{}
	var existingOrder []alertKey
	for rows.Next() {
		var (
			r        openAlertRow
			kind     string
			severity string
			dev      sql.NullString
			comp     sql.NullString
			ackedAt  sql.NullTime
		)
		if err := rows.Scan(&r.ID, &kind, &severity, &dev, &comp, &r.Summary,
			&r.OpenedAt, &r.LastSeenAt, &r.ClearStreak, &ackedAt); err != nil {
			rows.Close()
			return 0, 0, 0, repositoryUnavailable(err)
		}
		r.Kind = contracts.AlertKindV1(kind)
		r.Severity = contracts.AlertSeverityV1(severity)
		if dev.Valid {
			v := dev.String
			r.DeviceID = &v
		}
		if comp.Valid {
			v := comp.String
			r.Component = &v
		}
		if ackedAt.Valid {
			t := ackedAt.Time.UTC()
			r.AcknowledgedAt = &t
		}
		k := keyForAlert(r.Kind, r.Component)
		existingByKey[k] = r
		existingOrder = append(existingOrder, k)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, 0, repositoryUnavailable(err)
	}
	rows.Close()

	desiredSet := make(map[alertKey]desiredAlert, len(desired))
	for _, d := range desired {
		k := keyForAlert(d.Kind, d.Component)
		desiredSet[k] = d
		if cur, ok := existingByKey[k]; ok {
			seenAt := now
			if seenAt.Before(cur.OpenedAt.UTC()) {
				seenAt = cur.OpenedAt.UTC()
			}
			if _, err := tx.ExecContext(ctx, `UPDATE alerts
				SET last_seen_at = $3, severity = $4, summary = $5, clear_streak = 0
				WHERE deployment_id = $1 AND id = $2 AND resolved_at IS NULL`,
				s.deploymentID, cur.ID, seenAt, string(d.Severity), d.Summary); err != nil {
				return 0, 0, 0, repositoryUnavailable(err)
			}
			refreshed++
			continue
		}

		var devArg any
		if deviceID != nil {
			devArg = *deviceID
		}
		var compArg any
		if d.Component != nil {
			compArg = *d.Component
		}
		var alertID int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO alerts
			(deployment_id, kind, severity, device_id, component, summary, opened_at, last_seen_at, clear_streak)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $7, 0)
			RETURNING id`,
			s.deploymentID, string(d.Kind), string(d.Severity), devArg, compArg, d.Summary, now).
			Scan(&alertID); err != nil {
			return 0, 0, 0, repositoryUnavailable(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_events
			(deployment_id, alert_id, event_type, kind, severity, device_id, component, summary, opened_at, acknowledged_at, resolved_at, occurred_at)
			VALUES ($1, $2, 'opened', $3, $4, $5, $6, $7, $8, NULL, NULL, $8)`,
			s.deploymentID, alertID, string(d.Kind), string(d.Severity), devArg, compArg, d.Summary, now); err != nil {
			return 0, 0, 0, repositoryUnavailable(err)
		}
		opened++
	}

	for _, k := range existingOrder {
		if _, stillActive := desiredSet[k]; stillActive {
			continue
		}
		cur := existingByKey[k]
		if !immediateResolve && cur.ClearStreak == 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE alerts
				SET clear_streak = 1
				WHERE deployment_id = $1 AND id = $2 AND resolved_at IS NULL`,
				s.deploymentID, cur.ID); err != nil {
				return 0, 0, 0, repositoryUnavailable(err)
			}
			continue
		}
		resolvedAt := now
		if resolvedAt.Before(cur.OpenedAt.UTC()) {
			resolvedAt = cur.OpenedAt.UTC()
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alerts
			SET resolved_at = $3, clear_streak = clear_streak + 1
			WHERE deployment_id = $1 AND id = $2 AND resolved_at IS NULL`,
			s.deploymentID, cur.ID, resolvedAt); err != nil {
			return 0, 0, 0, repositoryUnavailable(err)
		}
		var devArg any
		if cur.DeviceID != nil {
			devArg = *cur.DeviceID
		}
		var compArg any
		if cur.Component != nil {
			compArg = *cur.Component
		}
		var ackArg any
		if cur.AcknowledgedAt != nil {
			ackArg = *cur.AcknowledgedAt
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_events
			(deployment_id, alert_id, event_type, kind, severity, device_id, component, summary, opened_at, acknowledged_at, resolved_at, occurred_at)
			VALUES ($1, $2, 'resolved', $3, $4, $5, $6, $7, $8, $9, $10, $10)`,
			s.deploymentID, cur.ID, string(cur.Kind), string(cur.Severity), devArg, compArg, cur.Summary, cur.OpenedAt.UTC(), ackArg, resolvedAt); err != nil {
			return 0, 0, 0, repositoryUnavailable(err)
		}
		resolved++
	}

	if err := repositoryCommit(tx); err != nil {
		return 0, 0, 0, err
	}
	return opened, refreshed, resolved, nil
}
