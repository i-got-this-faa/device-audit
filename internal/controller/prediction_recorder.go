package controller

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/health"
)

const (
	// DefaultPredictionMinInterval is the default minimum interval between
	// recorded predictions for one device (one quarter of health.MaxEvidenceAge,
	// keeping active devices fresh well before the 1h ExpiresAt boundary).
	DefaultPredictionMinInterval = 15 * time.Minute
	// DefaultPredictionSweepInterval is how often the recorder sweeps for
	// enrolled active devices whose telemetry needs a recorded prediction.
	DefaultPredictionSweepInterval = 5 * time.Minute
	// DefaultPredictionPageSize is the number of due devices read per keyset page.
	DefaultPredictionPageSize = 64
	// MaxPredictionPageSize bounds one keyset page read.
	MaxPredictionPageSize = 256
	// DefaultPredictionMaxPerSweep bounds devices evaluated in one sweep pass
	// so a large backlog never monopolizes the database connection pool.
	DefaultPredictionMaxPerSweep = 1024
	// MaxPredictionPendingDevices bounds the in-memory async notification set;
	// excess hints are dropped and recovered by the periodic sweep.
	MaxPredictionPendingDevices = 4096
	// DefaultPredictionEvalTimeout bounds one device's health evaluation transaction.
	DefaultPredictionEvalTimeout = 15 * time.Second
	// DefaultPredictionSweepTimeout bounds one periodic sweep pass.
	DefaultPredictionSweepTimeout = 5 * time.Minute
	// DefaultPredictionDrainBatch bounds notified devices processed before
	// checking for cancellation or a scheduled sweep tick.
	DefaultPredictionDrainBatch = 64
)

// PredictionRecorderConfig configures automatic, bounded prediction recording
// for enrolled active devices that send telemetry.
type PredictionRecorderConfig struct {
	Health        HealthConfig
	MinInterval   time.Duration
	SweepInterval time.Duration
	PageSize      int
	MaxPerSweep   int
	EvalTimeout   time.Duration
	SweepTimeout  time.Duration
	Logger        *slog.Logger
}

// PredictionSweepResult summarizes one bounded sweep pass across due devices.
type PredictionSweepResult struct {
	Recorded int
	Skipped  int
	Failed   int
	HasMore  bool
}

// ValidatePredictionInterval checks that a prediction schedule duration is
// positive and does not exceed maxAge (default health.MaxEvidenceAge = 1h).
func ValidatePredictionInterval(flagName string, d, maxAge time.Duration) error {
	if maxAge <= 0 {
		maxAge = health.MaxEvidenceAge
	}
	if d <= 0 || d > maxAge {
		return fmt.Errorf("%s must be positive and at most %s", flagName, maxAge)
	}
	return nil
}

// PredictionRecorder evaluates and persists device health predictions on a
// bounded schedule. Accepted telemetry schedules an asynchronous, debounced
// device check without blocking ingestion, and a periodic keyset-paginated
// sweep catches up devices across restarts, notification bursts, and retries.
//
// Evaluations run serially on one worker so background prediction recording
// never starves the controller's bounded database connection pool.
type PredictionRecorder struct {
	repo          *PostgresRepository
	health        HealthConfig
	minInterval   time.Duration
	sweepInterval time.Duration
	pageSize      int
	maxPerSweep   int
	evalTimeout   time.Duration
	sweepTimeout  time.Duration
	logger        *slog.Logger

	wake chan struct{}

	mu           sync.Mutex
	pending      map[string]struct{}
	lastRecorded map[string]time.Time
	sweepCursor  string

	// recordDevice overrides the repository evaluation step in tests.
	recordDevice func(ctx context.Context, deviceID string) (recorded bool, lastPredAsOf time.Time, err error)
}

// NewPredictionRecorder validates cfg, binds the recorder to repository so
// accepted evidence triggers asynchronous debounced checks, and returns it.
func NewPredictionRecorder(repository *PostgresRepository, cfg PredictionRecorderConfig) (*PredictionRecorder, error) {
	if repository == nil {
		return nil, errors.New("prediction recorder needs a durable repository")
	}
	if cfg.Health.MaxEvidenceAge < 0 {
		return nil, errors.New("prediction max evidence age cannot be negative")
	}
	maxAge := cfg.Health.MaxEvidenceAge
	if maxAge == 0 {
		maxAge = health.MaxEvidenceAge
	}
	minInterval := cfg.MinInterval
	if minInterval == 0 {
		minInterval = DefaultPredictionMinInterval
	}
	if err := ValidatePredictionInterval("--prediction-min-interval", minInterval, maxAge); err != nil {
		return nil, err
	}
	sweepInterval := cfg.SweepInterval
	if sweepInterval == 0 {
		sweepInterval = DefaultPredictionSweepInterval
	}
	if err := ValidatePredictionInterval("--prediction-sweep-interval", sweepInterval, maxAge); err != nil {
		return nil, err
	}
	pageSize := cfg.PageSize
	if pageSize == 0 {
		pageSize = DefaultPredictionPageSize
	}
	if pageSize < 1 || pageSize > MaxPredictionPageSize {
		return nil, fmt.Errorf("prediction page size must be between 1 and %d", MaxPredictionPageSize)
	}
	maxPerSweep := cfg.MaxPerSweep
	if maxPerSweep == 0 {
		maxPerSweep = DefaultPredictionMaxPerSweep
	}
	if maxPerSweep < 1 {
		return nil, errors.New("prediction max devices per sweep must be positive")
	}
	evalTimeout := cfg.EvalTimeout
	if evalTimeout == 0 {
		evalTimeout = DefaultPredictionEvalTimeout
	}
	if evalTimeout < 0 {
		return nil, errors.New("prediction evaluation timeout must be positive")
	}
	sweepTimeout := cfg.SweepTimeout
	if sweepTimeout == 0 {
		sweepTimeout = DefaultPredictionSweepTimeout
	}
	if sweepTimeout < 0 {
		return nil, errors.New("prediction sweep timeout must be positive")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	r := &PredictionRecorder{
		repo:          repository,
		health:        cfg.Health,
		minInterval:   minInterval,
		sweepInterval: sweepInterval,
		pageSize:      pageSize,
		maxPerSweep:   maxPerSweep,
		evalTimeout:   evalTimeout,
		sweepTimeout:  sweepTimeout,
		logger:        logger,
		wake:          make(chan struct{}, 1),
		pending:       make(map[string]struct{}),
		lastRecorded:  make(map[string]time.Time),
	}
	r.recordDevice = func(ctx context.Context, deviceID string) (bool, time.Time, error) {
		return r.repo.recordScheduledDevicePrediction(ctx, r.health, deviceID, r.repo.now().UTC(), r.minInterval)
	}
	repository.predictions.Store(r)
	return r, nil
}

// Notify schedules an asynchronous, debounced prediction check for deviceID
// after durable evidence commits. It never blocks ingestion and drops hints
// when the bounded pending set is full; the periodic sweep catches up.
func (r *PredictionRecorder) Notify(deviceID string) {
	if r == nil || !repositoryIDPattern.MatchString(deviceID) {
		return
	}
	now := r.repo.now().UTC()
	r.mu.Lock()
	if last, ok := r.lastRecorded[deviceID]; ok {
		if delta := now.Sub(last); delta >= 0 && delta < r.minInterval {
			r.mu.Unlock()
			return
		}
	}
	enqueued := false
	if _, exists := r.pending[deviceID]; !exists && len(r.pending) < MaxPredictionPendingDevices {
		r.pending[deviceID] = struct{}{}
		enqueued = true
	}
	r.mu.Unlock()
	if enqueued {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

// Run performs a startup sweep, processes asynchronous evidence notifications,
// and runs periodic bounded sweeps until ctx is canceled.
func (r *PredictionRecorder) Run(ctx context.Context) {
	ticker := time.NewTicker(r.sweepInterval)
	defer ticker.Stop()

	r.runSweep(ctx)

	for {
		if ctx.Err() != nil {
			return
		}
		if r.drainPending(ctx) {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.runSweep(ctx)
			default:
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
		case <-ticker.C:
			r.runSweep(ctx)
		}
	}
}

func (r *PredictionRecorder) runSweep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	_, _ = r.Sweep(ctx)
}

// Sweep runs one bounded keyset-paginated pass over active devices with
// accepted telemetry due for a prediction record. A failing device is logged
// and never blocks remaining devices.
func (r *PredictionRecorder) Sweep(ctx context.Context) (PredictionSweepResult, error) {
	sweepCtx, cancel := context.WithTimeout(ctx, r.sweepTimeout)
	defer cancel()

	r.mu.Lock()
	after := r.sweepCursor
	r.mu.Unlock()

	var res PredictionSweepResult
	processed := 0
	for processed < r.maxPerSweep {
		if sweepCtx.Err() != nil {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			res.HasMore = true
			r.setSweepCursor(after)
			r.logger.LogAttrs(ctx, slog.LevelWarn, "device prediction sweep reached time budget; remaining devices deferred to next sweep",
				slog.String("event", "prediction_sweep_timeout"),
				slog.String("deployment_id", r.repo.deploymentID),
				slog.Int("recorded", res.Recorded),
				slog.Int("failed", res.Failed),
			)
			return res, nil
		}

		limit := min(r.pageSize, r.maxPerSweep-processed)
		devices, hasMorePage, err := r.repo.duePredictionDevices(sweepCtx, after, limit, r.minInterval)
		if err != nil {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			// Keep the progress already made, or a query that fails after the
			// first pages would restart the same devices every sweep.
			r.setSweepCursor(after)
			reason, action := classifyPredictionFailure(err)
			r.logger.LogAttrs(ctx, slog.LevelWarn, "device prediction sweep query failed",
				slog.String("event", "prediction_sweep_failed"),
				slog.String("deployment_id", r.repo.deploymentID),
				slog.String("reason", reason),
				slog.String("action", action),
			)
			return res, err
		}
		if len(devices) == 0 {
			r.setSweepCursor("")
			return res, nil
		}

		for _, deviceID := range devices {
			if sweepCtx.Err() != nil {
				if ctx.Err() != nil {
					return res, ctx.Err()
				}
				res.HasMore = true
				r.setSweepCursor(after)
				r.logger.LogAttrs(ctx, slog.LevelWarn, "device prediction sweep reached time budget; remaining devices deferred to next sweep",
					slog.String("event", "prediction_sweep_timeout"),
					slog.String("deployment_id", r.repo.deploymentID),
					slog.Int("recorded", res.Recorded),
					slog.Int("failed", res.Failed),
				)
				return res, nil
			}
			after = deviceID
			processed++
			recorded, evalErr := r.evaluateOne(sweepCtx, deviceID)
			switch {
			case evalErr != nil:
				if ctx.Err() != nil {
					return res, ctx.Err()
				}
				res.Failed++
			case recorded:
				res.Recorded++
			default:
				res.Skipped++
			}
		}

		if !hasMorePage {
			r.setSweepCursor("")
			return res, nil
		}
		if processed >= r.maxPerSweep {
			res.HasMore = true
			r.setSweepCursor(after)
			return res, nil
		}
	}

	r.setSweepCursor("")
	return res, nil
}

func (r *PredictionRecorder) setSweepCursor(cursor string) {
	r.mu.Lock()
	r.sweepCursor = cursor
	r.mu.Unlock()
}

func (r *PredictionRecorder) drainPending(ctx context.Context) bool {
	batch := r.takePending(DefaultPredictionDrainBatch)
	if len(batch) == 0 {
		return false
	}
	for _, deviceID := range batch {
		if ctx.Err() != nil {
			return false
		}
		_, _ = r.evaluateOne(ctx, deviceID)
	}
	r.mu.Lock()
	more := len(r.pending) > 0
	r.mu.Unlock()
	return more
}

func (r *PredictionRecorder) takePending(limit int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 {
		return nil
	}
	ids := make([]string, 0, len(r.pending))
	for id := range r.pending {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	for _, id := range ids {
		delete(r.pending, id)
	}
	return ids
}

func (r *PredictionRecorder) evaluateOne(parentCtx context.Context, deviceID string) (bool, error) {
	evalCtx, cancel := context.WithTimeout(parentCtx, r.evalTimeout)
	defer cancel()

	recorded, lastPredAsOf, err := r.recordDevice(evalCtx, deviceID)
	if err != nil {
		if parentCtx.Err() != nil {
			return false, parentCtx.Err()
		}
		reason, action := classifyPredictionFailure(err)
		r.logger.LogAttrs(parentCtx, slog.LevelWarn, "device prediction recording failed",
			slog.String("event", "prediction_record_failed"),
			slog.String("deployment_id", r.repo.deploymentID),
			slog.String("device_id", deviceID),
			slog.String("reason", reason),
			slog.String("action", action),
		)
		return false, err
	}
	if !lastPredAsOf.IsZero() {
		r.rememberRecorded(deviceID, lastPredAsOf)
	}
	return recorded, nil
}

func (r *PredictionRecorder) rememberRecorded(deviceID string, asOf time.Time) {
	now := r.repo.now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.lastRecorded[deviceID]; !exists && len(r.lastRecorded) >= MaxPredictionPendingDevices {
		for id, ts := range r.lastRecorded {
			if delta := now.Sub(ts); delta < 0 || delta >= r.minInterval {
				delete(r.lastRecorded, id)
			}
		}
		if len(r.lastRecorded) >= MaxPredictionPendingDevices {
			clear(r.lastRecorded)
		}
	}
	r.lastRecorded[deviceID] = asOf.UTC()
}

// classifyPredictionFailure maps an evaluation error to a bounded, actionable
// operator reason and next step without ever echoing raw telemetry payloads,
// SQL text, or connection credentials.
func classifyPredictionFailure(err error) (reason, action string) {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "evaluation_timeout", "check PostgreSQL latency and query load; this device will retry on the next sweep"
	case errors.Is(err, ErrPredictionEvidenceBroken):
		return "evidence_integrity_failed", "inspect stored device_evidence and model_approvals integrity for this device"
	case errors.Is(err, ErrPredictionInvalid):
		return "invalid_prediction_assessment", "inspect telemetry schema and feature inputs for this device"
	case errors.Is(err, ErrDeviceStateScope):
		return "deployment_scope_mismatch", "verify controller --deployment-id matches the database deployment binding"
	case errors.Is(err, ErrDeviceStateInvalid):
		return "invalid_device_state", "verify device identifier and prediction recorder configuration"
	case errors.Is(err, ErrRepositoryUnavailable):
		msg := err.Error()
		if strings.Contains(msg, "invalid telemetry payload") ||
			strings.Contains(msg, "condition window payload") ||
			strings.Contains(msg, "stored sample ") {
			return "corrupt_telemetry_payload", "inspect stored device_evidence payloads for this device; other devices continue normally"
		}
		return "storage_unavailable", "check PostgreSQL availability and connection pool; this device will retry on the next sweep"
	default:
		return "evaluation_failed", "inspect controller health and database state; this device will retry on the next sweep"
	}
}

// duePredictionDevices returns up to limit enrolled, active devices after the
// keyset cursor that have accepted telemetry at or before now and either have
// no recorded prediction yet or have newer accepted telemetry after minInterval.
func (s *PostgresRepository) duePredictionDevices(ctx context.Context, after string, limit int, minInterval time.Duration) ([]string, bool, error) {
	if limit < 1 || limit > MaxPredictionPageSize || (after != "" && !repositoryIDPattern.MatchString(after)) {
		return nil, false, ErrDeviceStateInvalid
	}
	asOf := s.now().UTC().Truncate(time.Microsecond)
	dueBefore := asOf.Add(-minInterval)
	rows, err := s.db.QueryContext(ctx, `SELECT d.device_id
		FROM device_enrollments d
		CROSS JOIN LATERAL (
			SELECT e.sequence
			FROM device_evidence e
			WHERE e.deployment_id = d.deployment_id
			  AND e.device_id = d.device_id
			  AND e.collected_at <= $4
			ORDER BY e.collected_at DESC, e.sequence DESC
			LIMIT 1
		) ev
		LEFT JOIN LATERAL (
			SELECT p.as_of, p.evidence_sequence
			FROM device_predictions p
			WHERE p.deployment_id = d.deployment_id
			  AND p.device_id = d.device_id
			ORDER BY p.as_of DESC, p.id DESC
			LIMIT 1
		) lp ON true
		WHERE d.deployment_id = $1
		  AND d.revoked_at IS NULL
		  AND NOT EXISTS (
			  SELECT 1 FROM device_lifecycle_events l
			  WHERE l.deployment_id = d.deployment_id
			    AND l.device_id = d.device_id
			    AND l.action IN ('retire', 'remove')
		  )
		  AND d.device_id > $2
		  AND (
			  lp.as_of IS NULL
			  OR (
				  lp.as_of <= $5
				  AND (lp.evidence_sequence IS NULL OR ev.sequence <> lp.evidence_sequence)
			  )
		  )
		ORDER BY d.device_id ASC
		LIMIT $3`, s.deploymentID, after, limit+1, asOf, dueBefore)
	if err != nil {
		return nil, false, repositoryUnavailable(err)
	}
	defer rows.Close()

	devices := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, false, repositoryUnavailable(err)
		}
		devices = append(devices, id)
	}
	if err := rows.Err(); err != nil {
		return nil, false, repositoryUnavailable(err)
	}
	hasMore := len(devices) > limit
	if hasMore {
		devices = devices[:limit]
	}
	return devices, hasMore, nil
}

// recordScheduledDevicePrediction atomically verifies device eligibility
// (active, non-revoked/retired/removed, accepted telemetry at or before asOf,
// outside minInterval with newer evidence than the latest prediction) and
// persists a prediction record inside one repeatable-read snapshot transaction.
func (s *PostgresRepository) recordScheduledDevicePrediction(
	ctx context.Context,
	cfg HealthConfig,
	deviceID string,
	asOf time.Time,
	minInterval time.Duration,
) (bool, time.Time, error) {
	if !repositoryIDPattern.MatchString(deviceID) || asOf.IsZero() || cfg.MaxEvidenceAge < 0 || minInterval < 0 {
		return false, time.Time{}, ErrDeviceStateInvalid
	}
	asOf = asOf.UTC().Truncate(time.Microsecond)

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return false, time.Time{}, repositoryUnavailable(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return false, time.Time{}, repositoryUnavailable(err)
	}

	var revokedAt sql.NullTime
	var inactive bool
	err = tx.QueryRowContext(ctx, `SELECT d.revoked_at,
		EXISTS (
			SELECT 1 FROM device_lifecycle_events l
			WHERE l.deployment_id = d.deployment_id
			  AND l.device_id = d.device_id
			  AND l.action IN ('retire', 'remove')
		)
		FROM device_enrollments d
		WHERE d.deployment_id = $1 AND d.device_id = $2`,
		s.deploymentID, deviceID).Scan(&revokedAt, &inactive)
	if errors.Is(err, sql.ErrNoRows) {
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, repositoryUnavailable(err)
	}
	if revokedAt.Valid || inactive {
		return false, time.Time{}, nil
	}

	var latestEvSeq uint64
	err = tx.QueryRowContext(ctx, `SELECT sequence
		FROM device_evidence
		WHERE deployment_id = $1 AND device_id = $2 AND collected_at <= $3
		ORDER BY collected_at DESC, sequence DESC
		LIMIT 1`, s.deploymentID, deviceID, asOf).Scan(&latestEvSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, repositoryUnavailable(err)
	}

	var prevAsOf time.Time
	var prevEvSeq sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT as_of, evidence_sequence
		FROM device_predictions
		WHERE deployment_id = $1 AND device_id = $2
		ORDER BY as_of DESC, id DESC
		LIMIT 1`, s.deploymentID, deviceID).Scan(&prevAsOf, &prevEvSeq)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, time.Time{}, repositoryUnavailable(err)
	}
	if err == nil {
		prevAsOf = prevAsOf.UTC()
		if delta := asOf.Sub(prevAsOf); minInterval > 0 && delta >= 0 && delta < minInterval {
			return false, prevAsOf, nil
		}
		if prevEvSeq.Valid && uint64(prevEvSeq.Int64) == latestEvSeq {
			return false, prevAsOf, nil
		}
	}

	dh, err := s.evaluateDeviceHealthTx(ctx, tx, cfg, deviceID, asOf, nil)
	if err != nil {
		return false, time.Time{}, err
	}
	if _, err := s.insertDevicePrediction(ctx, tx, dh); err != nil {
		return false, time.Time{}, err
	}
	if err := repositoryCommit(tx); err != nil {
		return false, time.Time{}, err
	}
	return true, asOf, nil
}

// evidenceAccepted notifies the attached PredictionRecorder after a new
// telemetry envelope commits. It never blocks ingestion and does nothing when
// no recorder is attached.
func (s *PostgresRepository) evidenceAccepted(deviceID string) {
	if recorder := s.predictions.Load(); recorder != nil {
		recorder.Notify(deviceID)
	}
}
