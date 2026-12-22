package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"github.com/i-got-this-faa/device-audit/networking/mesh"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

const hardwareDigestFile = "hardware-identity.sha256"

type hardwareReporter struct {
	store   *identityStore
	enabled atomic.Bool
	wake    chan struct{}
	collect func(context.Context) (contracts.HardwareIdentityV1, error)
	client  func() *http.Client
}

func startHardwareReporter(ctx context.Context, store *identityStore, sender *meshEvidenceSender, caps []string) *hardwareReporter {
	r := &hardwareReporter{store: store, wake: make(chan struct{}, 1), collect: telemetry.PlatformHardwareIdentity, client: func() *http.Client {
		// Borrow the concurrent HTTP client. Only evidence owns reconnects,
		// key fallback and teardown. A session reset can discard this attempt.
		sender.mu.Lock()
		defer sender.mu.Unlock()
		if sender.closed || sender.client == nil {
			return nil
		}
		return sender.client.HTTPClient()
	}}
	r.observe(caps)
	go r.run(ctx)
	return r
}

func (r *hardwareReporter) observe(caps []string) {
	enabled := slices.Contains(caps, contracts.CapabilityHardwareIdentityV1)
	if !r.enabled.Swap(enabled) && enabled {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

func (r *hardwareReporter) run(ctx context.Context) {
	const interval = 6 * time.Hour
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
			ticker.Reset(interval)
		case <-ticker.C:
		}
		r.check(ctx)
	}
}

func (r *hardwareReporter) check(ctx context.Context) {
	if !r.enabled.Load() || ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	h, err := r.collect(ctx)
	if err != nil {
		return
	}
	data, err := h.Canonical()
	if err != nil {
		return
	}
	digest := sha256.Sum256(data)
	last, _ := r.store.read(hardwareDigestFile)
	if bytes.Equal(last, digest[:]) {
		return
	}
	client := r.client()
	if client == nil || !r.enabled.Load() || ctx.Err() != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+mesh.ApplicationHost+"/v1/hardware-identity", bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		_ = r.store.replace(hardwareDigestFile, hardwareDigestFile+".tmp", digest[:])
	}
}
