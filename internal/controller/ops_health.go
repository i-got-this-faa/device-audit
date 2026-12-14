package controller

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
)

// OPS04 #135: operational health, bounded metrics and actionable alerts.
//
// Nothing here carries a device, account, manifest or transaction identifier.
// Every metric has a fixed name and at most a fixed, small label set, so the
// series count does not grow with the fleet.

// storageErrors counts failed repository calls since process start.
var storageErrors atomic.Uint64
var deprecatedInstallerRedemptions atomic.Uint64

// Dependency names, the only values of the dependency label.
const (
	OpsDependencyDatabase = "database"
	OpsDependencyRelay    = "relay"
	OpsDependencyChain    = "chain"
	// OpsDependencyRelayAdmission is the controller-written relay admission file.
	OpsDependencyRelayAdmission = "relay_admission"
)

// Alert IDs, the only values of the alert label. Each has a runbook entry in
// docs/operations/health-metrics.md.
const (
	AlertDatabaseUnavailable   = "database_unavailable"
	AlertRelayUnavailable      = "relay_unavailable"
	AlertChainUnavailable      = "chain_unavailable"
	AlertRelayAdmissionStale   = "relay_admission_stale"
	AlertStorageErrors         = "storage_errors"
	AlertIngestionLag          = "ingestion_lag"
	AlertRoundFailures         = "federated_round_failures"
	AlertAnchorReverted        = "anchor_reverted"
	AlertAnchorPendingTooLong  = "anchor_pending_too_long"
	AlertAdmissionOverload     = "admission_overload"
	opsProbeTimeout            = 3 * time.Second
	opsProbeCacheTTL           = 5 * time.Second
	opsMinimumMetricsTokenSize = 24
)

// OpsThresholds are the documented alert thresholds. A zero field takes its default.
type OpsThresholds struct {
	// IngestionLag fires when the newest accepted telemetry sample is older.
	IngestionLag time.Duration
	// StorageErrorCount fires when at least this many storage errors happen
	// within StorageErrorWindow, and clears when the window passes without them.
	StorageErrorCount  int
	StorageErrorWindow time.Duration
	// RoundFailures fires when this many federated aggregations failed (other
	// than by cancellation) within RoundFailureWindow.
	RoundFailures      int
	RoundFailureWindow time.Duration
	// AnchorPendingAge fires when the oldest anchor transaction that is not yet
	// final has waited longer.
	AnchorPendingAge time.Duration
	// AdmissionRefusals fires when at least this many requests were refused for
	// overload (all classes together) within AdmissionWindow, and clears when
	// the window passes without that many.
	AdmissionRefusals int
	AdmissionWindow   time.Duration
}

func (t OpsThresholds) withDefaults() OpsThresholds {
	if t.IngestionLag <= 0 {
		t.IngestionLag = 15 * time.Minute
	}
	if t.StorageErrorCount <= 0 {
		t.StorageErrorCount = 5
	}
	if t.StorageErrorWindow <= 0 {
		t.StorageErrorWindow = 5 * time.Minute
	}
	if t.RoundFailures <= 0 {
		t.RoundFailures = 3
	}
	if t.RoundFailureWindow <= 0 {
		t.RoundFailureWindow = 24 * time.Hour
	}
	if t.AnchorPendingAge <= 0 {
		t.AnchorPendingAge = 2 * time.Hour
	}
	if t.AdmissionRefusals <= 0 {
		t.AdmissionRefusals = 10
	}
	if t.AdmissionWindow <= 0 {
		t.AdmissionWindow = 5 * time.Minute
	}
	return t
}

// OpsProbe checks one dependency. A nil error means available.
type OpsProbe func(ctx context.Context) error

// OpsAlert is one alert's current state.
type OpsAlert struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Firing   bool   `json:"firing"`
	Summary  string `json:"summary"`
}

// OpsSnapshot is one evaluation. Optional measurements are nil when they could
// not be read, never zero: a dependency outage must not look like a quiet system.
type OpsSnapshot struct {
	CheckedAt    time.Time         `json:"checked_at"`
	Ready        bool              `json:"ready"`
	Dependencies map[string]string `json:"dependencies"`
	// NewestSampleAgeSeconds is the age of the newest accepted telemetry sample.
	NewestSampleAgeSeconds *float64 `json:"newest_sample_age_seconds"`
	StorageErrorsTotal     uint64   `json:"storage_errors_total"`
	StorageErrorsInWindow  uint64   `json:"storage_errors_in_window"`
	// AggregationFailures counts failed, non-cancelled aggregations in the window.
	AggregationFailures *int `json:"federated_aggregation_failures"`
	// AnchorTransactions counts signed transactions by newest observed state.
	AnchorTransactions         map[string]int `json:"anchor_transactions"`
	AnchorOldestPendingSeconds *float64       `json:"anchor_oldest_pending_age_seconds"`
	// Admission lists each configured limiter, and AdmissionRefusalsInWindow
	// counts requests refused for overload within the alert window.
	Admission                 []AdmissionStats `json:"admission"`
	AdmissionRefusalsInWindow uint64           `json:"admission_refusals_in_window"`
	Alerts                    []OpsAlert       `json:"alerts"`
}

type storageSample struct {
	at    time.Time
	count uint64
}

// OpsHealthService probes dependencies and derives metrics and alerts from live
// reads. It stores nothing; a restart forgets the storage-error window.
type OpsHealthService struct {
	repository   *PostgresRepository
	auth         *auth.Service
	metricsToken string
	thresholds   OpsThresholds
	now          func() time.Time

	mu      sync.Mutex
	probes  map[string]OpsProbe
	cached  *OpsSnapshot
	samples []storageSample
	firing  map[string]bool

	admission        []*AdmissionLimiter
	admissionSamples []storageSample
}

// NewOpsHealthService builds the service. consoleAuth may be nil, which leaves
// the administrator route unregistered. A metrics token, when set, enables
// /metrics; it must be at least 24 bytes.
func NewOpsHealthService(repository *PostgresRepository, consoleAuth *auth.Service, metricsToken string, thresholds OpsThresholds) (*OpsHealthService, error) {
	if repository == nil {
		return nil, errors.New("operational health requires the durable repository")
	}
	metricsToken = strings.TrimSpace(metricsToken)
	if metricsToken != "" && len(metricsToken) < opsMinimumMetricsTokenSize {
		return nil, fmt.Errorf("metrics token must be at least %d bytes", opsMinimumMetricsTokenSize)
	}
	s := &OpsHealthService{repository: repository, auth: consoleAuth, metricsToken: metricsToken, thresholds: thresholds.withDefaults(),
		now: repository.now, probes: map[string]OpsProbe{}, firing: map[string]bool{}}
	if s.now == nil {
		s.now = time.Now
	}
	s.probes[OpsDependencyDatabase] = func(ctx context.Context) error { return repository.db.PingContext(ctx) }
	s.samples = []storageSample{{at: s.now(), count: storageErrors.Load()}}
	return s, nil
}

// AddProbe registers an optional dependency. Only the names above are accepted,
// which bounds the dependency label.
func (s *OpsHealthService) AddProbe(name string, probe OpsProbe) error {
	switch name {
	case OpsDependencyDatabase, OpsDependencyRelay, OpsDependencyChain, OpsDependencyRelayAdmission:
	default:
		return fmt.Errorf("unknown operational dependency %q", name)
	}
	if probe == nil {
		return errors.New("probe is required")
	}
	s.mu.Lock()
	s.probes[name] = probe
	s.cached = nil
	s.mu.Unlock()
	return nil
}

// AddAdmission registers a limiter whose state is exported and whose refusals
// drive the admission_overload alert. One limiter per class.
func (s *OpsHealthService) AddAdmission(l *AdmissionLimiter) error {
	if l == nil {
		return errors.New("admission limiter is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.admission {
		if existing.Class() == l.Class() {
			return fmt.Errorf("admission class %q is already registered", l.Class())
		}
	}
	s.admission = append(s.admission, l)
	s.admissionSamples = nil
	s.cached = nil
	return nil
}

// Register adds the readiness, metrics and administrator routes.
func (s *OpsHealthService) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /readyz", s.ready)
	if s.metricsToken != "" {
		mux.HandleFunc("GET /metrics", s.metrics)
	}
	if s.auth != nil {
		mux.Handle("GET /console/api/ops/health", s.auth.RequireRole(auth.RoleAdmin, http.HandlerFunc(s.adminHealth)))
	}
}

// Evaluate probes the dependencies and reads the measurements. A result newer
// than five seconds is reused so scrapes do not multiply load on the database.
func (s *OpsHealthService) Evaluate(ctx context.Context) OpsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	if s.cached != nil && now.Sub(s.cached.CheckedAt) >= 0 && now.Sub(s.cached.CheckedAt) < opsProbeCacheTTL {
		return *s.cached
	}
	snap := OpsSnapshot{CheckedAt: now, Dependencies: map[string]string{}, AnchorTransactions: map[string]int{}}
	type outcome struct {
		name string
		err  error
	}
	results := make(chan outcome, len(s.probes))
	for name, probe := range s.probes {
		go func() {
			probeCtx, cancel := context.WithTimeout(ctx, opsProbeTimeout)
			defer cancel()
			results <- outcome{name: name, err: probe(probeCtx)}
		}()
	}
	for range s.probes {
		r := <-results
		if r.err != nil {
			snap.Dependencies[r.name] = "failing"
		} else {
			snap.Dependencies[r.name] = "ok"
		}
	}
	for _, name := range []string{OpsDependencyDatabase, OpsDependencyRelay, OpsDependencyChain, OpsDependencyRelayAdmission} {
		if _, configured := s.probes[name]; !configured {
			snap.Dependencies[name] = "not_configured"
		}
	}
	snap.Ready = true
	for _, state := range snap.Dependencies {
		if state == "failing" {
			snap.Ready = false
		}
	}

	current := storageErrors.Load()
	snap.StorageErrorsTotal = current
	s.samples = append(s.samples, storageSample{at: now, count: current})
	snap.StorageErrorsInWindow = s.storageErrorsInWindow(now, current)
	s.readAdmission(now, &snap)

	if snap.Dependencies[OpsDependencyDatabase] == "ok" {
		s.readDatabaseMeasurements(ctx, now, &snap)
	}
	snap.Alerts = s.alerts(snap)
	s.logTransitions(snap.Alerts)
	s.cached = &snap
	return snap
}

// storageErrorsInWindow counts errors since the newest sample at or before the
// window start, or since the first sample while the service is younger than it.
func (s *OpsHealthService) storageErrorsInWindow(now time.Time, current uint64) uint64 {
	return windowedCount(&s.samples, now, s.thresholds.StorageErrorWindow, current)
}

// readAdmission copies each limiter's counters and counts refusals in the window.
func (s *OpsHealthService) readAdmission(now time.Time, snap *OpsSnapshot) {
	if len(s.admission) == 0 {
		return
	}
	var refused uint64
	for _, limiter := range s.admission {
		if stats, ok := limiter.Stats(); ok {
			snap.Admission = append(snap.Admission, stats)
			refused += stats.Rejected()
		}
	}
	sort.Slice(snap.Admission, func(i, j int) bool { return snap.Admission[i].Class < snap.Admission[j].Class })
	if len(s.admissionSamples) == 0 {
		s.admissionSamples = []storageSample{{at: now, count: refused}}
	} else {
		s.admissionSamples = append(s.admissionSamples, storageSample{at: now, count: refused})
	}
	snap.AdmissionRefusalsInWindow = windowedCount(&s.admissionSamples, now, s.thresholds.AdmissionWindow, refused)
}

// windowedCount returns how much a monotonic counter grew within window. It
// keeps the newest sample at or before the window start and drops older ones.
func windowedCount(samples *[]storageSample, now time.Time, window time.Duration, current uint64) uint64 {
	start := now.Add(-window)
	keep := 0
	for i, sample := range *samples {
		if !sample.at.After(start) {
			keep = i
		}
	}
	*samples = append([]storageSample(nil), (*samples)[keep:]...)
	if len(*samples) > 4096 {
		*samples = append((*samples)[:1], (*samples)[len(*samples)-2048:]...)
	}
	return current - (*samples)[0].count
}

func (s *OpsHealthService) readDatabaseMeasurements(ctx context.Context, now time.Time, snap *OpsSnapshot) {
	r := s.repository
	queryCtx, cancel := context.WithTimeout(ctx, opsProbeTimeout)
	defer cancel()
	var newest sql.NullTime
	if err := r.db.QueryRowContext(queryCtx, `SELECT max(received_at) FROM device_evidence WHERE deployment_id=$1`, r.deploymentID).Scan(&newest); err == nil && newest.Valid {
		age := now.Sub(newest.Time).Seconds()
		if age < 0 {
			age = 0
		}
		snap.NewestSampleAgeSeconds = &age
	}
	var failures int
	if err := r.db.QueryRowContext(queryCtx, `SELECT count(*) FROM federated_aggregations WHERE deployment_id=$1 AND status='failed'
		AND failure_reason IS DISTINCT FROM 'cancelled' AND created_at > $2`, r.deploymentID, now.Add(-s.thresholds.RoundFailureWindow)).Scan(&failures); err == nil {
		snap.AggregationFailures = &failures
	}
	rows, err := r.db.QueryContext(queryCtx, `SELECT COALESCE(o.state, 'pending'), count(*), min(t.created_at)
		FROM audit_anchor_transactions t
		LEFT JOIN LATERAL (SELECT state FROM audit_anchor_receipts WHERE deployment_id=t.deployment_id AND transaction_reference=t.transaction_reference
			ORDER BY observation_id DESC LIMIT 1) o ON true
		WHERE t.deployment_id=$1 GROUP BY 1`, r.deploymentID)
	if err != nil {
		return
	}
	defer rows.Close()
	counts := map[string]int{"pending": 0, "finalized": 0, "reverted": 0, "unverified": 0}
	var oldest *time.Time
	for rows.Next() {
		var state string
		var n int
		var first time.Time
		if err := rows.Scan(&state, &n, &first); err != nil {
			return
		}
		if _, known := counts[state]; !known {
			return
		}
		counts[state] = n
		if state == "pending" || state == "unverified" {
			if oldest == nil || first.Before(*oldest) {
				f := first
				oldest = &f
			}
		}
	}
	if rows.Err() != nil {
		return
	}
	snap.AnchorTransactions = counts
	if oldest != nil {
		age := now.Sub(*oldest).Seconds()
		snap.AnchorOldestPendingSeconds = &age
	}
}

func (s *OpsHealthService) alerts(snap OpsSnapshot) []OpsAlert {
	t := s.thresholds
	dependency := func(name, id, severity, summary string) OpsAlert {
		return OpsAlert{ID: id, Severity: severity, Firing: snap.Dependencies[name] == "failing", Summary: summary}
	}
	lag := snap.NewestSampleAgeSeconds != nil && *snap.NewestSampleAgeSeconds > t.IngestionLag.Seconds()
	failures := snap.AggregationFailures != nil && *snap.AggregationFailures >= t.RoundFailures
	reverted := snap.AnchorTransactions["reverted"] > 0
	pending := snap.AnchorOldestPendingSeconds != nil && *snap.AnchorOldestPendingSeconds > t.AnchorPendingAge.Seconds()
	return []OpsAlert{
		dependency(OpsDependencyDatabase, AlertDatabaseUnavailable, "critical", "PostgreSQL did not answer a ping within three seconds."),
		dependency(OpsDependencyRelay, AlertRelayUnavailable, "critical", "The DERP relay did not accept a connection within three seconds."),
		dependency(OpsDependencyRelayAdmission, AlertRelayAdmissionStale, "critical", "The relay admission file could not be published, so the relay may still admit a revoked, retired or superseded device key."),
		dependency(OpsDependencyChain, AlertChainUnavailable, "warning", "The chain node did not answer, or serves another chain than the pinned deployment."),
		{ID: AlertStorageErrors, Severity: "warning", Firing: snap.StorageErrorsInWindow >= uint64(t.StorageErrorCount),
			Summary: fmt.Sprintf("At least %d storage errors within %s.", t.StorageErrorCount, t.StorageErrorWindow)},
		{ID: AlertIngestionLag, Severity: "warning", Firing: lag,
			Summary: fmt.Sprintf("No telemetry sample has been accepted for more than %s.", t.IngestionLag)},
		{ID: AlertRoundFailures, Severity: "warning", Firing: failures,
			Summary: fmt.Sprintf("At least %d federated aggregations failed within %s.", t.RoundFailures, t.RoundFailureWindow)},
		{ID: AlertAdmissionOverload, Severity: "warning", Firing: len(snap.Admission) > 0 && snap.AdmissionRefusalsInWindow >= uint64(t.AdmissionRefusals),
			Summary: fmt.Sprintf("At least %d requests were refused for overload within %s.", t.AdmissionRefusals, t.AdmissionWindow)},
		{ID: AlertAnchorReverted, Severity: "critical", Firing: reverted,
			Summary: "An audit anchor transaction's newest observation is reverted."},
		{ID: AlertAnchorPendingTooLong, Severity: "warning", Firing: pending,
			Summary: fmt.Sprintf("An audit anchor transaction has not been finalized for more than %s.", t.AnchorPendingAge)},
	}
}

// logTransitions logs each alert once when it starts and once when it recovers.
func (s *OpsHealthService) logTransitions(alerts []OpsAlert) {
	for _, alert := range alerts {
		was := s.firing[alert.ID]
		switch {
		case alert.Firing && !was:
			slog.Warn("operational alert firing", "alert", alert.ID, "severity", alert.Severity, "summary", alert.Summary)
		case !alert.Firing && was:
			slog.Info("operational alert recovered", "alert", alert.ID)
		}
		s.firing[alert.ID] = alert.Firing
	}
}

// Run evaluates every interval until ctx ends, so the storage-error window and
// alert transitions are observed even when nothing scrapes the endpoints.
func (s *OpsHealthService) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		s.Evaluate(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Ready reports whether every configured dependency answers, from a fresh check.
func (s *OpsHealthService) Ready(ctx context.Context) (bool, map[string]string) {
	snap := s.Evaluate(ctx)
	return snap.Ready, snap.Dependencies
}

func (s *OpsHealthService) ready(w http.ResponseWriter, r *http.Request) {
	ready, dependencies := s.Ready(r.Context())
	status, text := http.StatusOK, "ready"
	if !ready {
		status, text = http.StatusServiceUnavailable, "not_ready"
	}
	writeJSON(w, status, map[string]any{"status": text, "dependencies": dependencies})
}

func (s *OpsHealthService) adminHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Evaluate(r.Context()))
}

func (s *OpsHealthService) metrics(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	token, found := strings.CutPrefix(header, "Bearer ")
	if !found || subtle.ConstantTimeCompare([]byte(token), []byte(s.metricsToken)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		setNoStoreHeaders(w)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	snap := s.Evaluate(r.Context())
	var b strings.Builder
	gauge := func(name, help string) { fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name) }
	bool01 := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	gauge("device_audit_ready", "1 when every configured dependency answers.")
	fmt.Fprintf(&b, "device_audit_ready %d\n", bool01(snap.Ready))
	gauge("device_audit_dependency_up", "1 when a configured dependency answered its latest check. Unconfigured dependencies are omitted.")
	names := make([]string, 0, len(snap.Dependencies))
	for name := range snap.Dependencies {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if snap.Dependencies[name] != "not_configured" {
			fmt.Fprintf(&b, "device_audit_dependency_up{dependency=%q} %d\n", name, bool01(snap.Dependencies[name] == "ok"))
		}
	}
	fmt.Fprintf(&b, "# HELP device_audit_storage_errors_total Failed repository calls since process start.\n# TYPE device_audit_storage_errors_total counter\ndevice_audit_storage_errors_total %d\n", snap.StorageErrorsTotal)
	fmt.Fprintf(&b, "# HELP device_audit_deprecated_installer_redemptions_total Successful installer-token-request.v1 exchanges since process start.\n# TYPE device_audit_deprecated_installer_redemptions_total counter\ndevice_audit_deprecated_installer_redemptions_total %d\n", deprecatedInstallerRedemptions.Load())
	if snap.NewestSampleAgeSeconds != nil {
		gauge("device_audit_ingestion_newest_sample_age_seconds", "Age of the newest accepted telemetry sample. Omitted when the database cannot be read or no sample exists.")
		fmt.Fprintf(&b, "device_audit_ingestion_newest_sample_age_seconds %g\n", *snap.NewestSampleAgeSeconds)
	}
	if snap.AggregationFailures != nil {
		gauge("device_audit_federated_aggregation_failures", "Failed, non-cancelled federated aggregations within the alert window.")
		fmt.Fprintf(&b, "device_audit_federated_aggregation_failures %d\n", *snap.AggregationFailures)
	}
	if snap.Dependencies[OpsDependencyDatabase] == "ok" {
		gauge("device_audit_anchor_transactions", "Audit anchor transactions by newest observed state.")
		for _, state := range []string{"pending", "finalized", "reverted", "unverified"} {
			fmt.Fprintf(&b, "device_audit_anchor_transactions{state=%q} %d\n", state, snap.AnchorTransactions[state])
		}
	}
	if snap.AnchorOldestPendingSeconds != nil {
		gauge("device_audit_anchor_oldest_pending_age_seconds", "Age of the oldest anchor transaction that is pending or unverified.")
		fmt.Fprintf(&b, "device_audit_anchor_oldest_pending_age_seconds %g\n", *snap.AnchorOldestPendingSeconds)
	}
	if len(snap.Admission) > 0 {
		gauge("device_audit_admission_in_flight", "Requests being served, by admission class.")
		for _, a := range snap.Admission {
			fmt.Fprintf(&b, "device_audit_admission_in_flight{class=%q} %d\n", a.Class, a.InFlight)
		}
		gauge("device_audit_admission_queued", "Requests waiting for a slot, by admission class.")
		for _, a := range snap.Admission {
			fmt.Fprintf(&b, "device_audit_admission_queued{class=%q} %d\n", a.Class, a.Queued)
		}
		gauge("device_audit_admission_limit", "Configured limit by admission class and kind (in_flight or queue).")
		for _, a := range snap.Admission {
			fmt.Fprintf(&b, "device_audit_admission_limit{class=%q,kind=\"in_flight\"} %d\ndevice_audit_admission_limit{class=%q,kind=\"queue\"} %d\n", a.Class, a.MaxInFlight, a.Class, a.MaxQueue)
		}
		fmt.Fprintf(&b, "# HELP device_audit_admission_admitted_total Requests admitted since start, by class.\n# TYPE device_audit_admission_admitted_total counter\n")
		for _, a := range snap.Admission {
			fmt.Fprintf(&b, "device_audit_admission_admitted_total{class=%q} %d\n", a.Class, a.Admitted)
		}
		fmt.Fprintf(&b, "# HELP device_audit_admission_refused_total Requests refused for overload since start, by class and cause.\n# TYPE device_audit_admission_refused_total counter\n")
		for _, a := range snap.Admission {
			fmt.Fprintf(&b, "device_audit_admission_refused_total{class=%q,cause=%q} %d\ndevice_audit_admission_refused_total{class=%q,cause=%q} %d\n",
				a.Class, AdmissionQueueFull, a.RejectedFull, a.Class, AdmissionWaitTimeout, a.RejectedTimeout)
		}
	}
	gauge("device_audit_alert_firing", "1 while the named alert is firing. See docs/operations/health-metrics.md.")
	for _, alert := range snap.Alerts {
		fmt.Fprintf(&b, "device_audit_alert_firing{alert=%q,severity=%q} %d\n", alert.ID, alert.Severity, bool01(alert.Firing))
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	setNoStoreHeaders(w)
	_, _ = w.Write([]byte(b.String()))
}
