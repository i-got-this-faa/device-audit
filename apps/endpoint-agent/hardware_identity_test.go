package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

func TestHardwareIdentityCapabilityRetryAndDigest(t *testing.T) {
	store, _ := testStore(t)
	data, err := os.ReadFile("../../packages/contracts/fixtures/hardware-identity/valid.json")
	if err != nil {
		t.Fatal(err)
	}
	h, err := contracts.DecodeHardwareIdentityV1(data)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != "POST" || req.URL.Path != "/v1/hardware-identity" {
			t.Fatal("wrong request")
		}
		status := 204
		if calls == 1 {
			status = 503
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("private response"))}, nil
	})}
	r := hardwareReporter{store: store, client: func() *http.Client { return client }, collect: func(context.Context) (contracts.HardwareIdentityV1, error) { return h, nil }}
	check := func(want int) {
		t.Helper()
		r.check(t.Context())
		if calls != want {
			t.Fatalf("got %d requests, want %d", calls, want)
		}
	}
	r.observe([]string{contracts.CapabilityComponentPartNumber})
	check(0)
	r.observe(contracts.ControllerCapabilities())
	check(1)
	if _, err := store.read(hardwareDigestFile); err == nil {
		t.Fatal("committed failed push")
	}
	check(2)
	check(2)
	if b, err := store.read(hardwareDigestFile); err != nil || len(b) != 32 {
		t.Fatal("missing digest")
	}
	h.Components[0].Serial = contracts.NewHardwareSerial("replacement")
	check(3)
	r.observe(nil)
	h.Components[0].Serial = contracts.NewHardwareSerial("another")
	check(3)
}

func TestHardwareReporterCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var reads atomic.Int32
		r := hardwareReporter{wake: make(chan struct{}, 1), collect: func(context.Context) (contracts.HardwareIdentityV1, error) {
			reads.Add(1)
			return contracts.HardwareIdentityV1{}, telemetry.ErrHardwareIdentityUnsupported
		}}
		go r.run(ctx)
		synctest.Wait()
		if reads.Load() != 0 {
			t.Fatal("read before negotiation")
		}
		r.observe(contracts.ControllerCapabilities())
		synctest.Wait()
		if reads.Load() != 1 {
			t.Fatal("missing start check")
		}
		r.observe(contracts.ControllerCapabilities())
		time.Sleep(6*time.Hour - time.Second)
		synctest.Wait()
		if reads.Load() != 1 {
			t.Fatal("early repeat check")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if reads.Load() != 2 {
			t.Fatal("missing six-hour retry")
		}
		r.observe(nil)
		time.Sleep(6 * time.Hour)
		synctest.Wait()
		if reads.Load() != 2 {
			t.Fatal("kept reading after downgrade")
		}
	})
}
