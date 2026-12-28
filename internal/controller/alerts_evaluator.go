package controller

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

const (
	// DefaultAlertSilentAfter is the silence window for device_silent alerts.
	// Laptops sleep, so this is deliberately much longer than the 15-minute
	// console offline display threshold.
	DefaultAlertSilentAfter = 24 * time.Hour
	// DefaultAlertNeverReportedAfter is how long an enrolled device may go with
	// zero evidence before device_never_reported opens.
	DefaultAlertNeverReportedAfter = time.Hour
	// DefaultAlertEvalInterval is how often the background evaluator runs.
	DefaultAlertEvalInterval = time.Minute
	// DefaultAlertPageSize bounds each keyset page of devices during one pass.
	DefaultAlertPageSize = 64
	// MaxAlertPageSize caps one keyset page read.
	MaxAlertPageSize = 256
	// DefaultAlertMaxDevicesPerPass bounds devices checked per pass so large
	// fleets cannot monopolize the database pool.
	DefaultAlertMaxDevicesPerPass = 1024
	// DefaultAlertDeviceTimeout bounds one device's read and reconcile work.
	DefaultAlertDeviceTimeout = 10 * time.Second
	// DefaultAlertPassTimeout bounds one evaluation pass.
	DefaultAlertPassTimeout = 2 * time.Minute
)

var (
	deviceManagedAlertKinds = []contracts.AlertKindV1{
		contracts.AlertKindDeviceSilent,
		contracts.AlertKindDeviceNeverReported,
		contracts.AlertKindComponentCritical,
		contracts.AlertKindComponentDegraded,
	}
	hardwareChangedAlertKinds = []contracts.AlertKindV1{
		contracts.AlertKindHardwareChanged,
	}
	allDeviceAlertKinds = []contracts.AlertKindV1{
		contracts.AlertKindDeviceSilent,
		contracts.AlertKindDeviceNeverReported,
		contracts.AlertKindComponentCritical,
		contracts.AlertKindComponentDegraded,
		contracts.AlertKindHardwareChanged,
	}
	opsManagedAlertKinds = []contracts.AlertKindV1{
		contracts.AlertKindControllerOps,
	}
)

// AlertEvaluatorConfig configures the background alert evaluator.
type AlertEvaluatorConfig struct {
	Ops *OpsHealthService
	// AgentRelease is watched for a paused rollout. Nil means no updates.
	AgentRelease       *AgentRelease
	SilentAfter        time.Duration
	NeverReportedAfter time.Duration
	EvalInterval       time.Duration
	PageSize           int
	MaxPerPass         int
	DeviceTimeout      time.Duration
	PassTimeout        time.Duration
	Logger             *slog.Logger
}

// AlertEvalResult summarizes one bounded evaluation pass.
type AlertEvalResult struct {
	DevicesEvaluated int
	Opened           int
	Refreshed        int
	Resolved         int
	Failed           int
	SkippedLocked    bool
	HasMore          bool
}

// AlertEvaluator periodically inspects enrolled devices, stored condition
// assessments and operational health signals to open, refresh and resolve
// durable alerts. A PostgreSQL advisory lock serializes passes across replicas.
type AlertEvaluator struct {
	repo               *PostgresRepository
	ops                *OpsHealthService
	agentRelease       *AgentRelease
	silentAfter        time.Duration
	neverReportedAfter time.Duration
	evalInterval       time.Duration
	pageSize           int
	maxPerPass         int
	deviceTimeout      time.Duration
	passTimeout        time.Duration
	logger             *slog.Logger
	lockKey            int64

	mu           sync.Mutex
	deviceCursor string

	// test hooks
	assessCondition func(ctx context.Context, deviceID string, asOf time.Time) (health.ConditionAssessment, error)
	afterLock       func(ctx context.Context)
}

// NewAlertEvaluator validates cfg and constructs an AlertEvaluator.
func NewAlertEvaluator(repository *PostgresRepository, cfg AlertEvaluatorConfig) (*AlertEvaluator, error) {
	if repository == nil {
		return nil, errors.New("alert evaluator requires a durable repository")
	}
	silentAfter := cfg.SilentAfter
	if silentAfter == 0 {
		silentAfter = DefaultAlertSilentAfter
	}
	if silentAfter < 0 {
		return nil, errors.New("alert silent threshold must be positive")
	}
	neverReportedAfter := cfg.NeverReportedAfter
	if neverReportedAfter == 0 {
		neverReportedAfter = DefaultAlertNeverReportedAfter
	}
	if neverReportedAfter < 0 {
		return nil, errors.New("alert never-reported threshold must be positive")
	}
	evalInterval := cfg.EvalInterval
	if evalInterval == 0 {
		evalInterval = DefaultAlertEvalInterval
	}
	if evalInterval < 0 {
		return nil, errors.New("alert evaluation interval must be positive")
	}
	pageSize := cfg.PageSize
	if pageSize == 0 {
		pageSize = DefaultAlertPageSize
	}
	if pageSize < 1 || pageSize > MaxAlertPageSize {
		return nil, fmt.Errorf("alert page size must be between 1 and %d", MaxAlertPageSize)
	}
	maxPerPass := cfg.MaxPerPass
	if maxPerPass == 0 {
		maxPerPass = DefaultAlertMaxDevicesPerPass
	}
	if maxPerPass < 1 {
		return nil, errors.New("alert max devices per pass must be positive")
	}
	deviceTimeout := cfg.DeviceTimeout
	if deviceTimeout == 0 {
		deviceTimeout = DefaultAlertDeviceTimeout
	}
	if deviceTimeout < 0 {
		return nil, errors.New("alert device timeout must be positive")
	}
	passTimeout := cfg.PassTimeout
	if passTimeout == 0 {
		passTimeout = DefaultAlertPassTimeout
	}
	if passTimeout < 0 {
		return nil, errors.New("alert pass timeout must be positive")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	h := fnv.New64a()
	_, _ = h.Write([]byte("device-audit:alert-evaluator:" + repository.deploymentID))
	e := &AlertEvaluator{
		repo:               repository,
		ops:                cfg.Ops,
		agentRelease:       cfg.AgentRelease,
		silentAfter:        silentAfter,
		neverReportedAfter: neverReportedAfter,
		evalInterval:       evalInterval,
		pageSize:           pageSize,
		maxPerPass:         maxPerPass,
		deviceTimeout:      deviceTimeout,
		passTimeout:        passTimeout,
		logger:             logger,
		lockKey:            int64(h.Sum64()),
	}
	e.assessCondition = repository.DeviceConditionAssessment
	return e, nil
}

// Run evaluates alerts immediately on startup and then on every evalInterval
// tick until ctx is canceled. It never depends on a console page being open.
func (e *AlertEvaluator) Run(ctx context.Context) {
	ticker := time.NewTicker(e.evalInterval)
	defer ticker.Stop()

	for {
		if _, err := e.EvaluateOnce(ctx); err != nil && ctx.Err() == nil {
			e.logger.Warn("alert evaluation pass failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type alertEvalDeviceRow struct {
	DeviceID         string
	EnrolledAt       time.Time
	RevokedAt        *time.Time
	LatestReceivedAt *time.Time
	HasOpenAlerts    bool
}

// EvaluateOnce executes one replica-safe, bounded evaluation pass.
func (e *AlertEvaluator) EvaluateOnce(ctx context.Context) (AlertEvalResult, error) {
	if ctx.Err() != nil {
		return AlertEvalResult{}, ctx.Err()
	}
	passCtx, cancel := context.WithTimeout(ctx, e.passTimeout)
	defer cancel()

	conn, err := e.repo.db.Conn(passCtx)
	if err != nil {
		return AlertEvalResult{}, repositoryUnavailable(err)
	}
	defer conn.Close()

	var acquired bool
	if err := conn.QueryRowContext(passCtx, `SELECT pg_try_advisory_lock($1)`, e.lockKey).Scan(&acquired); err != nil {
		return AlertEvalResult{}, repositoryUnavailable(err)
	}
	if !acquired {
		return AlertEvalResult{SkippedLocked: true}, nil
	}
	defer func() {
		unlockCtx, unlockCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer unlockCancel()
		_, _ = conn.ExecContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, e.lockKey)
	}()

	if e.afterLock != nil {
		e.afterLock(passCtx)
	}

	now := e.repo.now().UTC().Truncate(time.Microsecond)
	var result AlertEvalResult

	e.mu.Lock()
	cursor := e.deviceCursor
	e.mu.Unlock()

	for result.DevicesEvaluated < e.maxPerPass {
		if passCtx.Err() != nil {
			return result, passCtx.Err()
		}
		remaining := e.maxPerPass - result.DevicesEvaluated
		fetch := e.pageSize
		if remaining < fetch {
			fetch = remaining
		}
		devices, hasMore, err := e.listDevicePage(passCtx, cursor, fetch)
		if err != nil {
			// Database error: abort the pass without resolving or opening any alert.
			return result, err
		}
		if len(devices) == 0 {
			cursor = ""
			break
		}
		for _, dev := range devices {
			if passCtx.Err() != nil {
				e.setCursor(cursor)
				return result, passCtx.Err()
			}
			opened, refreshed, resolved, devErr := e.evaluateDevice(passCtx, now, dev)
			if devErr != nil {
				result.Failed++
				e.logger.Warn("device alert evaluation failed; leaving alerts unchanged", "device_id", dev.DeviceID, "error", devErr)
			} else {
				result.Opened += opened
				result.Refreshed += refreshed
				result.Resolved += resolved
			}
			result.DevicesEvaluated++
			cursor = dev.DeviceID
		}
		if !hasMore {
			cursor = ""
			break
		}
		if result.DevicesEvaluated >= e.maxPerPass {
			result.HasMore = true
			break
		}
	}
	e.setCursor(cursor)

	if e.ops != nil && passCtx.Err() == nil {
		opened, refreshed, resolved, opsErr := e.evaluateOps(passCtx, now)
		if opsErr != nil {
			result.Failed++
			e.logger.Warn("operational alert evaluation failed; leaving controller_ops alerts unchanged", "error", opsErr)
		} else {
			result.Opened += opened
			result.Refreshed += refreshed
			result.Resolved += resolved
		}
	}
	return result, nil
}

func (e *AlertEvaluator) setCursor(cursor string) {
	e.mu.Lock()
	e.deviceCursor = cursor
	e.mu.Unlock()
}

const alertListDevicePageQuery = `SELECT d.device_id, d.enrolled_at, d.revoked_at,
		ev.received_at,
		EXISTS (
			SELECT 1 FROM alerts a
			WHERE a.deployment_id = d.deployment_id
			  AND a.device_id = d.device_id
			  AND a.resolved_at IS NULL
		) AS has_open
		FROM device_enrollments d
		LEFT JOIN LATERAL (
			SELECT received_at FROM device_evidence
			WHERE deployment_id = d.deployment_id AND device_id = d.device_id
			ORDER BY sequence DESC LIMIT 1
		) ev ON true
		WHERE d.deployment_id = $1 AND ($2 = '' OR d.device_id COLLATE "C" > $2 COLLATE "C")
		ORDER BY d.device_id COLLATE "C" ASC
		LIMIT $3`

func (e *AlertEvaluator) listDevicePage(ctx context.Context, after string, limit int) ([]alertEvalDeviceRow, bool, error) {
	rows, err := e.repo.db.QueryContext(ctx, alertListDevicePageQuery, e.repo.deploymentID, after, limit+1)
	if err != nil {
		return nil, false, repositoryUnavailable(err)
	}
	defer rows.Close()

	var out []alertEvalDeviceRow
	for rows.Next() {
		var (
			row            alertEvalDeviceRow
			revokedAt      sql.NullTime
			latestReceived sql.NullTime
		)
		if err := rows.Scan(&row.DeviceID, &row.EnrolledAt, &revokedAt, &latestReceived, &row.HasOpenAlerts); err != nil {
			return nil, false, repositoryUnavailable(err)
		}
		row.EnrolledAt = row.EnrolledAt.UTC()
		if revokedAt.Valid {
			t := revokedAt.Time.UTC()
			row.RevokedAt = &t
		}
		if latestReceived.Valid {
			t := latestReceived.Time.UTC()
			row.LatestReceivedAt = &t
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, false, repositoryUnavailable(err)
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

func (e *AlertEvaluator) evaluateDevice(ctx context.Context, now time.Time, dev alertEvalDeviceRow) (opened, refreshed, resolved int, err error) {
	devCtx, cancel := context.WithTimeout(ctx, e.deviceTimeout)
	defer cancel()

	// Revoked/retired/removed devices cannot report again and can never flap back.
	if dev.RevokedAt != nil {
		if !dev.HasOpenAlerts {
			return 0, 0, 0, nil
		}
		devID := dev.DeviceID
		return e.repo.reconcileScopedAlerts(devCtx, now, &devID, allDeviceAlertKinds, nil, true)
	}

	var desired []desiredAlert
	if dev.LatestReceivedAt == nil {
		if now.Sub(dev.EnrolledAt) > e.neverReportedAfter {
			desired = append(desired, desiredAlert{
				Kind:     contracts.AlertKindDeviceNeverReported,
				Severity: contracts.AlertSeverityWarning,
				Summary:  fmt.Sprintf("Enrolled device has not reported telemetry for more than %s.", formatAlertWindow(e.neverReportedAfter)),
			})
		}
	} else {
		if now.Sub(*dev.LatestReceivedAt) > e.silentAfter {
			desired = append(desired, desiredAlert{
				Kind:     contracts.AlertKindDeviceSilent,
				Severity: contracts.AlertSeverityWarning,
				Summary:  fmt.Sprintf("Device has not reported telemetry for more than %s.", formatAlertWindow(e.silentAfter)),
			})
		}
		assessment, err := e.assessCondition(devCtx, dev.DeviceID, now)
		if err != nil {
			// Never turn a database or read failure into a resolved or opened alert.
			return 0, 0, 0, err
		}
		desired = append(desired, desiredComponentAlerts(assessment)...)
	}

	if len(desired) > 0 || dev.HasOpenAlerts {
		devID := dev.DeviceID
		o, rf, rs, err := e.repo.reconcileScopedAlerts(devCtx, now, &devID, deviceManagedAlertKinds, desired, false)
		if err != nil {
			return 0, 0, 0, err
		}
		opened += o
		refreshed += rf
		resolved += rs
	}

	ho, hrf, hrs, err := e.evaluateHardwareChanged(devCtx, now, dev.DeviceID)
	if err != nil {
		return opened, refreshed, resolved, err
	}
	opened += ho
	refreshed += hrf
	resolved += hrs
	return opened, refreshed, resolved, nil
}

// evaluateHardwareChanged opens one hardware_changed warning alert per device
// when non-initial hardware_changes rows record a replaced or removed part.
// It summarizes only component_id and kind (never serial numbers) and keeps
// the alert open until an administrator acknowledges it, resolving it on the
// next evaluation pass. Changes its summary did not include open a new alert.
func (e *AlertEvaluator) evaluateHardwareChanged(ctx context.Context, now time.Time, deviceID string) (opened, refreshed, resolved int, err error) {
	// last_seen_at is when the summary the administrator read was written. A
	// part that changed after it, even before the acknowledgement, is news.
	var openAckedAt sql.NullTime
	var summarizedAt time.Time
	var hasOpen bool
	err = e.repo.db.QueryRowContext(ctx, `SELECT acknowledged_at, last_seen_at FROM alerts
		WHERE deployment_id = $1 AND device_id = $2 AND kind = $3 AND resolved_at IS NULL
		LIMIT 1`, e.repo.deploymentID, deviceID, string(contracts.AlertKindHardwareChanged)).Scan(&openAckedAt, &summarizedAt)
	if err == nil {
		hasOpen = true
	} else if !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, 0, repositoryUnavailable(err)
	}

	var watermark time.Time
	if hasOpen && openAckedAt.Valid {
		// Administrator acknowledged the alert: resolve it now, then check for
		// any hardware changes that its summary did not include.
		devID := deviceID
		o, rf, rs, rerr := e.repo.reconcileScopedAlerts(ctx, now, &devID, hardwareChangedAlertKinds, nil, true)
		if rerr != nil {
			return 0, 0, 0, rerr
		}
		opened += o
		refreshed += rf
		resolved += rs
		watermark = summarizedAt.UTC()
		hasOpen = false
	} else {
		var lastSummarized sql.NullTime
		err = e.repo.db.QueryRowContext(ctx, `SELECT MAX(last_seen_at) FROM alerts
			WHERE deployment_id = $1 AND device_id = $2 AND kind = $3 AND resolved_at IS NOT NULL`,
			e.repo.deploymentID, deviceID, string(contracts.AlertKindHardwareChanged)).Scan(&lastSummarized)
		if err != nil {
			return 0, 0, 0, repositoryUnavailable(err)
		}
		if lastSummarized.Valid {
			watermark = lastSummarized.Time.UTC()
		}
	}

	rows, err := e.repo.db.QueryContext(ctx, `SELECT component_id, kind FROM hardware_changes
		WHERE deployment_id = $1 AND device_id = $2 AND NOT initial
		  AND kind IN ('replaced', 'removed')
		  AND ($3::timestamptz IS NULL OR seen_at > $3)
		ORDER BY seen_at ASC, change_id ASC`,
		e.repo.deploymentID, deviceID, nullableTime(watermark))
	if err != nil {
		return opened, refreshed, resolved, repositoryUnavailable(err)
	}
	defer rows.Close()

	var changes []hardwareChange
	for rows.Next() {
		var c hardwareChange
		if err := rows.Scan(&c.ComponentID, &c.Kind); err != nil {
			return opened, refreshed, resolved, repositoryUnavailable(err)
		}
		changes = append(changes, c)
	}
	if err := rows.Err(); err != nil {
		return opened, refreshed, resolved, repositoryUnavailable(err)
	}
	if len(changes) == 0 {
		// Unacknowledged hardware_changed alerts stay open until acknowledged;
		// do not auto-resolve here.
		return opened, refreshed, resolved, nil
	}

	devID := deviceID
	desired := []desiredAlert{{
		Kind:     contracts.AlertKindHardwareChanged,
		Severity: contracts.AlertSeverityWarning,
		Summary:  formatHardwareChangeSummary(changes),
	}}
	o, rf, rs, err := e.repo.reconcileScopedAlerts(ctx, now, &devID, hardwareChangedAlertKinds, desired, false)
	if err != nil {
		return opened, refreshed, resolved, err
	}
	return opened + o, refreshed + rf, resolved + rs, nil
}

func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// formatHardwareChangeSummary names only component IDs and change kinds
// (replaced/removed), never serial numbers, and bounds total length.
func formatHardwareChangeSummary(changes []hardwareChange) string {
	const maxItems = 5
	seen := map[string]bool{}
	var parts []string
	for _, c := range changes {
		entry := c.ComponentID + " " + c.Kind
		if seen[entry] {
			continue
		}
		seen[entry] = true
		parts = append(parts, entry)
	}
	if len(parts) > maxItems {
		extra := len(parts) - maxItems
		parts = append(parts[:maxItems], fmt.Sprintf("and %d more", extra))
	}
	return "Hardware changed: " + strings.Join(parts, ", ") + "."
}

// desiredComponentAlerts derives component_critical and component_degraded
// alerts directly from condition-rules.v1 findings without inventing new grading.
func desiredComponentAlerts(assessment health.ConditionAssessment) []desiredAlert {
	type compState struct {
		critical []string
		degraded []string
	}
	byComp := map[string]*compState{}
	for _, f := range assessment.Findings {
		if f.Status != health.ConditionCritical && f.Status != health.ConditionDegraded {
			continue
		}
		comp := alertComponentID(f.Kind, f.Component)
		st := byComp[comp]
		if st == nil {
			st = &compState{}
			byComp[comp] = st
		}
		label := f.Label
		if label == "" {
			label = f.Signal
		}
		if f.Status == health.ConditionCritical {
			st.critical = appendUnique(st.critical, label)
		} else {
			st.degraded = appendUnique(st.degraded, label)
		}
	}
	if len(byComp) == 0 {
		return nil
	}
	comps := make([]string, 0, len(byComp))
	for c := range byComp {
		comps = append(comps, c)
	}
	sort.Strings(comps)

	out := make([]desiredAlert, 0, len(comps))
	for _, c := range comps {
		st := byComp[c]
		compCopy := c
		if len(st.critical) > 0 {
			out = append(out, desiredAlert{
				Kind:      contracts.AlertKindComponentCritical,
				Severity:  contracts.AlertSeverityCritical,
				Component: &compCopy,
				Summary:   fmt.Sprintf("Component %s critical: %s.", c, strings.Join(st.critical, ", ")),
			})
		} else if len(st.degraded) > 0 {
			out = append(out, desiredAlert{
				Kind:      contracts.AlertKindComponentDegraded,
				Severity:  contracts.AlertSeverityWarning,
				Component: &compCopy,
				Summary:   fmt.Sprintf("Component %s degraded: %s.", c, strings.Join(st.degraded, ", ")),
			})
		}
	}
	return out
}

func alertComponentID(kind, component string) string {
	component = strings.TrimSpace(component)
	kind = strings.TrimSpace(kind)
	if component == "" {
		return kind
	}
	if kind == "" || component == kind || strings.HasPrefix(component, kind+":") {
		return component
	}
	return kind + ":" + component
}

func appendUnique(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}

func (e *AlertEvaluator) evaluateOps(ctx context.Context, now time.Time) (opened, refreshed, resolved int, err error) {
	snap := e.ops.Evaluate(ctx)
	// Do not reconcile operational alerts while the database check itself is
	// failing: missing measurements must never resolve or open alerts.
	if snap.Dependencies[OpsDependencyDatabase] != "ok" {
		return 0, 0, 0, ErrRepositoryUnavailable
	}
	var desired []desiredAlert
	for _, a := range snap.Alerts {
		if !a.Firing || a.ID == AlertDatabaseUnavailable {
			continue
		}
		sev := contracts.AlertSeverityWarning
		if a.Severity == string(contracts.AlertSeverityCritical) {
			sev = contracts.AlertSeverityCritical
		}
		comp := a.ID
		desired = append(desired, desiredAlert{
			Kind:      contracts.AlertKindControllerOps,
			Severity:  sev,
			Component: &comp,
			Summary:   a.Summary,
		})
	}
	if e.agentRelease != nil {
		policy, err := e.repo.agentUpdatePolicy(ctx, e.repo.db, e.agentRelease.Version, now)
		if err != nil {
			return 0, 0, 0, err
		}
		if policy.paused() {
			comp := "agent_updates"
			desired = append(desired, desiredAlert{Kind: contracts.AlertKindControllerOps, Severity: contracts.AlertSeverityWarning, Component: &comp,
				Summary: fmt.Sprintf("Agent updates to %s are paused: %d devices had trouble with it. Open Agent updates.", e.agentRelease.Version, policy.problems)})
		}
	}
	return e.repo.reconcileScopedAlerts(ctx, now, nil, opsManagedAlertKinds, desired, false)
}

func formatAlertWindow(d time.Duration) string {
	if d%time.Hour == 0 {
		h := int(d / time.Hour)
		if h == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", h)
	}
	if d%time.Minute == 0 {
		m := int(d / time.Minute)
		if m == 1 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", m)
	}
	return d.String()
}
