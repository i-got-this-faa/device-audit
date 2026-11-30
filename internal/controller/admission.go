package controller

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// OPS05 #144: bounded admission for the request classes that reach PostgreSQL.
//
// Without a limit, an overloaded controller accepts every connection, each
// request waits on the database pool until its own timeout, and memory and
// latency grow with the offered load. An AdmissionLimiter caps the requests in
// flight, keeps a short bounded queue behind that cap, and refuses the rest at
// once with 503 and Retry-After. A refused request never reached storage, so
// nothing is lost: the endpoint keeps its signed envelope in its spool and
// retries with backoff. Every refusal is counted and exported (see
// OpsHealthService), and a burst of refusals fires the admission_overload alert.

// Admission classes, the only values of the class label.
const (
	AdmissionEvidence   = "evidence"
	AdmissionEnrollment = "enrollment"
	AdmissionQuery      = "query"
)

// Refusal causes, the only values of the cause label.
const (
	AdmissionQueueFull   = "queue_full"
	AdmissionWaitTimeout = "wait_timeout"
)

const (
	// AdmissionMaxInFlightLimit and AdmissionMaxQueueLimit bound the settings
	// themselves, so a typo cannot turn the limiter into an unbounded queue.
	AdmissionMaxInFlightLimit = 1024
	AdmissionMaxQueueLimit    = 4096
	AdmissionMaxWaitLimit     = time.Minute
)

// AdmissionClasses lists the classes in metric order.
var AdmissionClasses = []string{AdmissionEvidence, AdmissionEnrollment, AdmissionQuery}

// AdmissionConfig sizes one limiter.
type AdmissionConfig struct {
	Class string
	// MaxInFlight requests run at once.
	MaxInFlight int
	// MaxQueue requests wait behind them. Zero refuses as soon as every slot is taken.
	MaxQueue int
	// MaxWait is the longest a queued request waits for a slot.
	MaxWait time.Duration
}

// DefaultAdmission returns the documented default for a class. The values come
// from the OPS05 measurements (docs/operations/capacity-limits.md); they keep
// the sum of in-flight requests at or below the database pool of ten.
func DefaultAdmission(class string) AdmissionConfig {
	switch class {
	case AdmissionEvidence:
		return AdmissionConfig{Class: class, MaxInFlight: 6, MaxQueue: 64, MaxWait: 2 * time.Second}
	case AdmissionEnrollment:
		return AdmissionConfig{Class: class, MaxInFlight: 2, MaxQueue: 32, MaxWait: 2 * time.Second}
	default:
		return AdmissionConfig{Class: class, MaxInFlight: 2, MaxQueue: 32, MaxWait: 2 * time.Second}
	}
}

// AdmissionStats is a point-in-time view of one limiter. Counters only grow.
type AdmissionStats struct {
	Class       string `json:"class"`
	MaxInFlight int    `json:"max_in_flight"`
	MaxQueue    int    `json:"max_queue"`
	InFlight    int    `json:"in_flight"`
	Queued      int    `json:"queued"`
	// PeakInFlight and PeakQueued are the high-water marks since start.
	PeakInFlight    int    `json:"peak_in_flight"`
	PeakQueued      int    `json:"peak_queued"`
	Admitted        uint64 `json:"admitted_total"`
	Delayed         uint64 `json:"delayed_total"`
	RejectedFull    uint64 `json:"rejected_queue_full_total"`
	RejectedTimeout uint64 `json:"rejected_wait_timeout_total"`
}

// Rejected is the total number of refused requests.
func (s AdmissionStats) Rejected() uint64 { return s.RejectedFull + s.RejectedTimeout }

// AdmissionLimiter caps concurrent work and the queue behind it. A nil limiter
// admits everything, which keeps tests and the in-memory development API unchanged.
type AdmissionLimiter struct {
	cfg   AdmissionConfig
	slots chan struct{}

	mu         sync.Mutex
	queued     int
	peakQueued int

	inFlight     atomic.Int64
	peakInFlight atomic.Int64
	admitted     atomic.Uint64
	delayed      atomic.Uint64
	rejectedFull atomic.Uint64
	rejectedWait atomic.Uint64
}

// NewAdmissionLimiter validates cfg and returns a limiter.
func NewAdmissionLimiter(cfg AdmissionConfig) (*AdmissionLimiter, error) {
	switch cfg.Class {
	case AdmissionEvidence, AdmissionEnrollment, AdmissionQuery:
	default:
		return nil, fmt.Errorf("unknown admission class %q", cfg.Class)
	}
	if cfg.MaxInFlight < 1 || cfg.MaxInFlight > AdmissionMaxInFlightLimit {
		return nil, fmt.Errorf("%s in-flight limit must be 1 to %d", cfg.Class, AdmissionMaxInFlightLimit)
	}
	if cfg.MaxQueue < 0 || cfg.MaxQueue > AdmissionMaxQueueLimit {
		return nil, fmt.Errorf("%s queue limit must be 0 to %d", cfg.Class, AdmissionMaxQueueLimit)
	}
	if cfg.MaxQueue > 0 && (cfg.MaxWait <= 0 || cfg.MaxWait > AdmissionMaxWaitLimit) {
		return nil, fmt.Errorf("%s maximum wait must be above zero and at most %s", cfg.Class, AdmissionMaxWaitLimit)
	}
	return &AdmissionLimiter{cfg: cfg, slots: make(chan struct{}, cfg.MaxInFlight)}, nil
}

// Class returns the limiter's class, or "" for a nil limiter.
func (l *AdmissionLimiter) Class() string {
	if l == nil {
		return ""
	}
	return l.cfg.Class
}

// Acquire takes a slot. On success it returns a release function and an empty
// cause. Otherwise the cause is AdmissionQueueFull, AdmissionWaitTimeout or
// "canceled" (the caller's context ended; that is not counted as a refusal).
func (l *AdmissionLimiter) Acquire(ctx context.Context) (func(), string) {
	if l == nil {
		return func() {}, ""
	}
	select {
	case l.slots <- struct{}{}:
		return l.admit(), ""
	default:
	}
	l.mu.Lock()
	if l.queued >= l.cfg.MaxQueue {
		l.mu.Unlock()
		l.rejectedFull.Add(1)
		return nil, AdmissionQueueFull
	}
	l.queued++
	l.peakQueued = max(l.peakQueued, l.queued)
	l.mu.Unlock()
	l.delayed.Add(1)
	defer func() {
		l.mu.Lock()
		l.queued--
		l.mu.Unlock()
	}()
	timer := time.NewTimer(l.cfg.MaxWait)
	defer timer.Stop()
	select {
	case l.slots <- struct{}{}:
		return l.admit(), ""
	case <-timer.C:
		l.rejectedWait.Add(1)
		return nil, AdmissionWaitTimeout
	case <-ctx.Done():
		return nil, "canceled"
	}
}

func (l *AdmissionLimiter) admit() func() {
	l.admitted.Add(1)
	now := l.inFlight.Add(1)
	for {
		peak := l.peakInFlight.Load()
		if now <= peak || l.peakInFlight.CompareAndSwap(peak, now) {
			break
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			l.inFlight.Add(-1)
			<-l.slots
		})
	}
}

// Stats reads the counters. A nil limiter reports nothing.
func (l *AdmissionLimiter) Stats() (AdmissionStats, bool) {
	if l == nil {
		return AdmissionStats{}, false
	}
	l.mu.Lock()
	queued, peakQueued := l.queued, l.peakQueued
	l.mu.Unlock()
	return AdmissionStats{Class: l.cfg.Class, MaxInFlight: l.cfg.MaxInFlight, MaxQueue: l.cfg.MaxQueue,
		InFlight: int(l.inFlight.Load()), Queued: queued, PeakInFlight: int(l.peakInFlight.Load()), PeakQueued: peakQueued,
		Admitted: l.admitted.Load(), Delayed: l.delayed.Load(), RejectedFull: l.rejectedFull.Load(), RejectedTimeout: l.rejectedWait.Load()}, true
}

// RetryAfterSeconds is the Retry-After value sent with a refusal.
func (l *AdmissionLimiter) RetryAfterSeconds() int {
	if l == nil {
		return 1
	}
	return max(1, int((l.cfg.MaxWait+time.Second-1)/time.Second))
}

// writeOverloaded answers a refused request. The body names the class and
// nothing else: no device, account or peer identifier.
func writeOverloaded(w http.ResponseWriter, l *AdmissionLimiter, cause string) {
	w.Header().Set("Retry-After", strconv.Itoa(l.RetryAfterSeconds()))
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "overloaded", "class": l.Class(), "cause": cause})
}

// Wrap admits each request through l. A canceled client gets no answer.
func (l *AdmissionLimiter) Wrap(next http.Handler) http.Handler {
	if l == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		release, cause := l.Acquire(r.Context())
		switch cause {
		case "":
			defer release()
			next.ServeHTTP(w, r)
		case "canceled":
			// The client has gone; there is nobody to answer.
		default:
			writeOverloaded(w, l, cause)
		}
	})
}
