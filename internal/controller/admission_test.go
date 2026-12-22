package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestLimiter(t *testing.T, class string, inFlight, queue int, wait time.Duration) *AdmissionLimiter {
	t.Helper()
	l, err := NewAdmissionLimiter(AdmissionConfig{Class: class, MaxInFlight: inFlight, MaxQueue: queue, MaxWait: wait})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestAdmissionConfigIsValidatedAndBounded(t *testing.T) {
	for name, cfg := range map[string]AdmissionConfig{
		"unknown class":      {Class: "other", MaxInFlight: 1},
		"no slots":           {Class: AdmissionEvidence},
		"too many slots":     {Class: AdmissionEvidence, MaxInFlight: AdmissionMaxInFlightLimit + 1},
		"negative queue":     {Class: AdmissionEvidence, MaxInFlight: 1, MaxQueue: -1},
		"unbounded queue":    {Class: AdmissionEvidence, MaxInFlight: 1, MaxQueue: AdmissionMaxQueueLimit + 1, MaxWait: time.Second},
		"queue without wait": {Class: AdmissionEvidence, MaxInFlight: 1, MaxQueue: 1},
		"wait too long":      {Class: AdmissionEvidence, MaxInFlight: 1, MaxQueue: 1, MaxWait: time.Hour},
	} {
		if _, err := NewAdmissionLimiter(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, class := range AdmissionClasses {
		if _, err := NewAdmissionLimiter(DefaultAdmission(class)); err != nil {
			t.Errorf("default for %s: %v", class, err)
		}
	}
	if _, err := NewAdmissionLimiter(AdmissionConfig{Class: AdmissionQuery, MaxInFlight: 1}); err != nil {
		t.Errorf("a limiter with no queue needs no wait: %v", err)
	}
}

func TestAdmissionRefusesWhenSlotsAndQueueAreFull(t *testing.T) {
	l := newTestLimiter(t, AdmissionEvidence, 2, 1, 30*time.Millisecond)
	ctx := context.Background()
	a, cause := l.Acquire(ctx)
	b, cause2 := l.Acquire(ctx)
	if cause != "" || cause2 != "" {
		t.Fatalf("free slots were refused: %q %q", cause, cause2)
	}
	// The third waits in the queue and times out; a fourth arriving meanwhile finds the queue full.
	done := make(chan string)
	go func() {
		_, c := l.Acquire(ctx)
		done <- c
	}()
	for {
		if s, _ := l.Stats(); s.Queued == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, c := l.Acquire(ctx); c != AdmissionQueueFull {
		t.Fatalf("fourth request: %q, want %q", c, AdmissionQueueFull)
	}
	if c := <-done; c != AdmissionWaitTimeout {
		t.Fatalf("queued request: %q, want %q", c, AdmissionWaitTimeout)
	}
	s, _ := l.Stats()
	if s.InFlight != 2 || s.Queued != 0 || s.PeakInFlight != 2 || s.PeakQueued != 1 || s.Admitted != 2 || s.Delayed != 1 ||
		s.RejectedFull != 1 || s.RejectedTimeout != 1 || s.Rejected() != 2 {
		t.Fatalf("stats %+v", s)
	}
	a()
	a() // a second release changes nothing
	b()
	if s, _ := l.Stats(); s.InFlight != 0 {
		t.Fatalf("in flight after release: %d", s.InFlight)
	}
	if r, c := l.Acquire(ctx); c != "" {
		t.Fatalf("a freed limiter refused: %q", c)
	} else {
		r()
	}
}

func TestAdmissionQueuedRequestRunsWhenASlotFrees(t *testing.T) {
	l := newTestLimiter(t, AdmissionQuery, 1, 4, 2*time.Second)
	ctx := context.Background()
	release, _ := l.Acquire(ctx)
	got := make(chan string, 1)
	go func() {
		r, c := l.Acquire(ctx)
		if r != nil {
			r()
		}
		got <- c
	}()
	for {
		if s, _ := l.Stats(); s.Queued == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	release()
	if c := <-got; c != "" {
		t.Fatalf("queued request was refused: %q", c)
	}
}

func TestAdmissionCanceledWaiterIsNotARefusal(t *testing.T) {
	l := newTestLimiter(t, AdmissionQuery, 1, 1, 5*time.Second)
	hold, _ := l.Acquire(context.Background())
	defer hold()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			if s, _ := l.Stats(); s.Queued == 1 {
				cancel()
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	if _, c := l.Acquire(ctx); c != "canceled" {
		t.Fatalf("cause %q", c)
	}
	if s, _ := l.Stats(); s.Rejected() != 0 || s.Queued != 0 {
		t.Fatalf("stats %+v", s)
	}
}

func TestAdmissionNeverExceedsTheInFlightLimitUnderContention(t *testing.T) {
	l := newTestLimiter(t, AdmissionEvidence, 3, 5, 50*time.Millisecond)
	var wg sync.WaitGroup
	var mu sync.Mutex
	running, highest, served, refused := 0, 0, 0, 0
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, cause := l.Acquire(context.Background())
			mu.Lock()
			defer mu.Unlock()
			if cause != "" {
				refused++
				return
			}
			running++
			highest = max(highest, running)
			served++
			mu.Unlock()
			time.Sleep(2 * time.Millisecond)
			mu.Lock()
			running--
			release()
		}()
	}
	wg.Wait()
	s, _ := l.Stats()
	if highest > 3 || s.PeakInFlight > 3 || s.PeakQueued > 5 {
		t.Fatalf("limits exceeded: running %d, stats %+v", highest, s)
	}
	if served+refused != 200 || uint64(served) != s.Admitted || uint64(refused) != s.Rejected() {
		t.Fatalf("served %d refused %d, stats %+v", served, refused, s)
	}
}

func TestAdmissionWrapRefusesWithRetryAfterAndNoIdentifiers(t *testing.T) {
	l := newTestLimiter(t, AdmissionEnrollment, 1, 0, 0)
	block, unblock := make(chan struct{}), make(chan struct{})
	handler := l.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(block)
		<-unblock
		w.WriteHeader(http.StatusNoContent)
	}))
	first := httptest.NewRecorder()
	finished := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, httptest.NewRequest(http.MethodPost, "/v1/enrollment", nil))
		close(finished)
	}()
	<-block
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodPost, "/v1/enrollment?device=device:secret", nil))
	if second.Code != http.StatusServiceUnavailable || second.Header().Get("Retry-After") != "1" {
		t.Fatalf("refusal: %d %v", second.Code, second.Header())
	}
	if body := second.Body.String(); !strings.Contains(body, `"overloaded"`) || strings.Contains(body, "device:secret") {
		t.Fatalf("body %q", body)
	}
	close(unblock)
	<-finished
	if first.Code != http.StatusNoContent {
		t.Fatalf("admitted request: %d", first.Code)
	}
}

func TestNilLimiterAdmitsEverything(t *testing.T) {
	var l *AdmissionLimiter
	release, cause := l.Acquire(context.Background())
	if cause != "" {
		t.Fatal(cause)
	}
	release()
	if _, ok := l.Stats(); ok || l.Class() != "" || l.RetryAfterSeconds() != 1 {
		t.Fatal("a nil limiter reported state")
	}
	called := false
	l.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !called {
		t.Fatal("a nil limiter blocked the handler")
	}
}

func TestAdmissionCoversGetAndHeadForEnrollmentReads(t *testing.T) {
	limiter := newTestLimiter(t, AdmissionEnrollment, 1, 0, 0)
	api := &API{enrollAdmit: limiter}
	handler := api.admission(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{"/v1/enrollment/discovery", "/v1/enrollment/mesh-delivery"} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(method, path, nil))
			if w.Code != http.StatusNoContent {
				t.Fatalf("%s %s: %d", method, path, w.Code)
			}
		}
	}
	if stats, _ := limiter.Stats(); stats.Admitted != 4 {
		t.Fatalf("expected every enrollment read to use the limiter; got %d", stats.Admitted)
	}
}

func TestAdmissionCoversSelectedQueryAndPricePosts(t *testing.T) {
	limiter := newTestLimiter(t, AdmissionQuery, 1, 0, 0)
	api := &API{queryAdmit: limiter}
	handler := api.admission(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, route := range []string{"/console/api/replacement-budget", "/console/api/assistant", "/console/api/peripheral-surveys", "/console/api/replacement-budget/other", "/console/api/assistant/other",
		"/console/api/component-library/price", "/console/api/component-library/price/remove", "/console/api/component-library/price/other"} {
		r := httptest.NewRecorder()
		handler.ServeHTTP(r, httptest.NewRequest(http.MethodPost, route, nil))
		if r.Code != http.StatusNoContent {
			t.Fatalf("%s: got %d", route, r.Code)
		}
	}
	if stats, _ := limiter.Stats(); stats.Admitted != 4 {
		t.Fatalf("only the selected POSTs should use query admission: %+v", stats)
	}
}
