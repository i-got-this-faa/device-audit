package telemetry

import (
	"context"
	"errors"
	"sync"
	"time"
)

// cachedRead is the read-and-reuse state that ConditionReader and
// InventoryReader share. Only one read runs at a time. A read still blocked
// in a system call when its deadline passes is abandoned; it keeps the slot
// until it returns and its late result is published then.
type cachedRead[T any] struct {
	mu       sync.Mutex
	last     *T
	readAt   time.Time
	read     bool
	inFlight bool
	// unseen is set when a read publishes a value and cleared by the first
	// call that returns it.
	unseen bool
}

// current returns the cached value, or reads a new one when interval has
// passed since the last read started. A failed, invalid or timed-out read
// returns nil and the error, and the next read waits for the interval. fresh
// is true for exactly one call per published value: the first that returns it.
func (c *cachedRead[T]) current(ctx context.Context, name string, read func(context.Context) (*T, error), validate func(*T) error,
	deadline, interval time.Duration, now func() time.Time) (value *T, fresh bool, err error) {
	if now == nil {
		now = time.Now
	}
	if deadline <= 0 || deadline > MaxSensorDeadline {
		deadline = DefaultSensorDeadline
	}
	c.mu.Lock()
	if c.inFlight || (c.read && now().Sub(c.readAt) < interval) {
		last, unseen := c.last, c.unseen
		c.unseen = false
		c.mu.Unlock()
		return last, unseen, nil
	}
	c.inFlight, c.read, c.readAt = true, true, now()
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	type outcome struct {
		v   *T
		err error
	}
	done := make(chan outcome, 1)
	// The worker publishes its result and frees the slot in one critical
	// section, before the caller can see the outcome. Only one read runs at
	// a time, so no older read can overwrite a newer one, and a call after
	// the interval always finds the slot free.
	go func() {
		out := outcome{err: errors.New("telemetry: " + name + " reader panicked")}
		defer func() {
			recover()
			c.mu.Lock()
			c.last = out.v
			if out.err != nil {
				c.last = nil
			}
			c.unseen = c.last != nil
			c.inFlight = false
			c.mu.Unlock()
			done <- out
		}()
		v, err := read(ctx)
		out = outcome{v: v, err: err}
		if err == nil && v != nil && validate != nil {
			if verr := validate(v); verr != nil {
				out = outcome{err: verr}
			}
		}
	}()
	var out outcome
	select {
	case out = <-done:
	case <-ctx.Done():
		// The worker is still running and keeps the slot until it returns.
		// Its late result is published then.
		out.err = ctx.Err()
	}
	if out.err != nil {
		return nil, false, out.err
	}
	c.mu.Lock()
	fresh = c.unseen && c.last == out.v
	if fresh {
		c.unseen = false
	}
	c.mu.Unlock()
	return out.v, fresh, nil
}
