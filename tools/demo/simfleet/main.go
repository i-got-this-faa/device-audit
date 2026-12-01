// Command simfleet keeps a few enrolled endpoints reporting for a demo. It runs
// the real endpoint-agent binary to sign each sample with the endpoint's
// admitted identity and deliver it over the mesh, exactly as the e2e harness
// does. The telemetry itself is synthetic: every payload declares
// source "fixture", so the console labels it and no device measurement is claimed.
//
//	simfleet --endpoints-dir demo/endpoints --mesh-server-key <key> \
//	  --ack-key-file demo/controller-ack.pub --derp-region-file demo/config/derp-region.json
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type config struct {
	agent, endpointsDir, meshServerKey, ackKeyFile, regionFile string
	interval                                                   time.Duration
}

// endpoint is one enrolled agent state directory and its synthetic load profile.
type endpoint struct {
	dir, deviceID string
	rng           *rand.Rand
	cpu, mem      float64
	disk, battery float64
	charging      bool
}

func main() {
	var c config
	flag.StringVar(&c.agent, "agent", "bin/endpoint-agent", "endpoint-agent binary")
	flag.StringVar(&c.endpointsDir, "endpoints-dir", "", "directory holding one enrolled agent state directory per endpoint")
	flag.StringVar(&c.meshServerKey, "mesh-server-key", "", "controller mesh public key")
	flag.StringVar(&c.ackKeyFile, "ack-key-file", "", "controller acknowledgement public key (PKIX PEM)")
	flag.StringVar(&c.regionFile, "derp-region-file", "", "DERP region JSON")
	flag.DurationVar(&c.interval, "interval", 30*time.Second, "time between samples per endpoint")
	flag.Parse()
	if c.endpointsDir == "" || c.meshServerKey == "" || c.ackKeyFile == "" || c.regionFile == "" {
		fmt.Fprintln(os.Stderr, "simfleet: --endpoints-dir, --mesh-server-key, --ack-key-file and --derp-region-file are required")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, c); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("simfleet stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, c config) error {
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	known := map[string]*endpoint{}
	for {
		// Rescan each round so an endpoint enrolled during the demo starts reporting.
		entries, err := os.ReadDir(c.endpointsDir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			dir := filepath.Join(c.endpointsDir, entry.Name())
			if !entry.IsDir() || known[dir] != nil {
				continue
			}
			if e, err := load(ctx, c, dir); err != nil {
				slog.Info("skipping endpoint that is not enrolled yet", "dir", dir, "reason", err)
			} else {
				known[dir] = e
				slog.Info("endpoint reporting", "device_id", e.deviceID)
			}
		}
		for _, e := range known {
			if err := report(ctx, c, e); err != nil {
				slog.Warn("sample not delivered; the next round retries", "device_id", e.deviceID, "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func load(ctx context.Context, c config, dir string) (*endpoint, error) {
	out, err := agent(ctx, c, nil, "--identity-status", "--state-dir", dir)
	if err != nil {
		return nil, err
	}
	var receipt contracts.EnrollmentAcceptedV1
	if err := json.Unmarshal(out, &receipt); err != nil || receipt.DeviceID == "" {
		return nil, fmt.Errorf("no enrollment receipt")
	}
	h := fnv.New64a()
	h.Write([]byte(receipt.DeviceID))
	seed := h.Sum64()
	rng := rand.New(rand.NewPCG(seed, seed>>7))
	return &endpoint{
		dir: dir, deviceID: receipt.DeviceID, rng: rng,
		cpu: 10 + rng.Float64()*30, mem: 35 + rng.Float64()*30,
		disk: 30 + rng.Float64()*55, battery: 40 + rng.Float64()*60,
	}, nil
}

// next advances a bounded random walk so each device has a stable character.
func (e *endpoint) next() contracts.TelemetryV2 {
	walk := func(v, step, lo, hi float64) float64 {
		return math.Min(hi, math.Max(lo, v+(e.rng.Float64()*2-1)*step))
	}
	e.cpu = walk(e.cpu, 12, 2, 98)
	e.mem = walk(e.mem, 4, 15, 95)
	e.disk = walk(e.disk, 0.05, 5, 99)
	if e.charging {
		e.battery = math.Min(100, e.battery+3)
		e.charging = e.battery < 100
	} else {
		e.battery = math.Max(5, e.battery-0.8)
		e.charging = e.battery <= 15
	}
	temp := 38 + e.cpu*0.45 + e.rng.Float64()*4
	latency := 8 + e.rng.ExpFloat64()*20
	metric := func(v float64, unit string) *contracts.MetricV2 {
		v = math.Round(v*10) / 10
		return &contracts.MetricV2{Value: &v, Unit: unit}
	}
	return contracts.TelemetryV2{
		SchemaVersion: contracts.TelemetryV2Version, DeviceID: e.deviceID,
		CollectedAt: time.Now().UTC().Truncate(time.Second), Source: "fixture",
		Metrics: contracts.MetricsV2{
			CPUUtilization: metric(e.cpu, "percent"), MemoryPercent: metric(e.mem, "percent"),
			DiskUsedPercent: metric(e.disk, "percent"), BatteryPercent: metric(e.battery, "percent"),
			TemperatureC: metric(temp, "celsius"), NetworkLatencyMS: metric(latency, "milliseconds"),
		},
		Inventory:     contracts.InventoryV2{Components: []contracts.ComponentV2{}},
		LogReferences: []contracts.LogReferenceV2{},
	}
}

func report(ctx context.Context, c config, e *endpoint) error {
	sample := e.next()
	if err := sample.Validate(); err != nil {
		return fmt.Errorf("invalid sample: %w", err)
	}
	payload, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	envelope, err := agent(ctx, c, payload, "--sign-evidence", "--state-dir", e.dir)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	_, err = agent(ctx, c, envelope, "--transport", "mesh", "--state-dir", e.dir,
		"--mesh-server-key", c.meshServerKey, "--controller-ack-key-file", c.ackKeyFile,
		"--derp-region-file", c.regionFile)
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}
	slog.Info("sample acknowledged", "device_id", e.deviceID, "cpu", *sample.Metrics.CPUUtilization.Value)
	return nil
}

func agent(ctx context.Context, c config, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.agent, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}
