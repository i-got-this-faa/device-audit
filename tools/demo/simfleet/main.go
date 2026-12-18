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
	// Slow-moving condition counters. profile picks the device's hardware.
	profile                    int
	designMWh, fullMWh, cycles float64
	powerOnHours, wear         float64
	mediaErrors, reallocated   float64
	pending                    float64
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
	if c.interval <= 0 {
		return fmt.Errorf("--interval must be positive, got %s", c.interval)
	}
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
	e := &endpoint{
		dir: dir, deviceID: receipt.DeviceID, rng: rng,
		cpu: 10 + rng.Float64()*30, mem: 35 + rng.Float64()*30,
		disk: 30 + rng.Float64()*55, battery: 40 + rng.Float64()*60,
		profile: int(seed % 3), designMWh: 45000 + float64(rng.IntN(6))*3000,
		cycles: float64(80 + rng.IntN(900)), powerOnHours: float64(2000 + rng.IntN(30000)),
		wear: float64(rng.IntN(70)),
	}
	e.fullMWh = e.designMWh * (0.97 - e.cycles/1800)
	if e.profile == 2 {
		e.reallocated = float64(rng.IntN(40))
	}
	return e, nil
}

// next advances a bounded random walk so each device has a stable character.
func (e *endpoint) next() contracts.TelemetryV2 {
	walk := func(v, step, lo, hi float64) float64 {
		return math.Min(hi, math.Max(lo, v+(e.rng.Float64()*2-1)*step))
	}
	e.cpu = walk(e.cpu, 12, 2, 98)
	e.mem = walk(e.mem, 4, 15, 95)
	e.disk = walk(e.disk, 0.05, 5, 99)
	metric := func(v float64, unit string) *contracts.MetricV2 {
		v = math.Round(v*10) / 10
		return &contracts.MetricV2{Value: &v, Unit: unit}
	}
	var batteryMetric *contracts.MetricV2
	if e.profile == 2 {
		batteryMetric = &contracts.MetricV2{Unit: "percent", MissingReason: "not_applicable"}
	} else {
		if e.charging {
			e.battery = math.Min(100, e.battery+3)
			e.charging = e.battery < 100
		} else {
			e.battery = math.Max(5, e.battery-0.8)
			e.charging = e.battery <= 15
		}
		batteryMetric = metric(e.battery, "percent")
	}
	temp := 38 + e.cpu*0.45 + e.rng.Float64()*4
	latency := 8 + e.rng.ExpFloat64()*20
	return contracts.TelemetryV2{
		SchemaVersion: contracts.TelemetryV2Version, DeviceID: e.deviceID,
		CollectedAt: time.Now().UTC().Truncate(time.Second), Source: "fixture",
		Metrics: contracts.MetricsV2{
			CPUUtilization: metric(e.cpu, "percent"), MemoryPercent: metric(e.mem, "percent"),
			DiskUsedPercent: metric(e.disk, "percent"), BatteryPercent: batteryMetric,
			TemperatureC: metric(temp, "celsius"), NetworkLatencyMS: metric(latency, "milliseconds"),
		},
		Inventory:     contracts.InventoryV2{Components: []contracts.ComponentV2{}},
		LogReferences: []contracts.LogReferenceV2{},
		Condition:     e.condition(),
	}
}

// condition ages the device's hardware a little each sample: battery capacity
// fades with charge cycles, the SSD wears and the hard disk of profile 2 grows
// reallocated and pending sectors. Profile 0 is a laptop with an NVMe SSD,
// profile 1 a laptop whose drive cannot read SMART without admin rights, and
// profile 2 a desktop with a SATA SSD and a hard disk.
func (e *endpoint) condition() *contracts.ConditionV1 {
	e.powerOnHours += 0.25
	if e.rng.Float64() < 0.02 {
		e.cycles++
		e.fullMWh = math.Max(e.designMWh*0.35, e.fullMWh-e.designMWh*0.0006)
	}
	if e.rng.Float64() < 0.01 {
		e.wear = math.Min(130, e.wear+1)
	}
	n := func(v float64, unit string) *contracts.MetricV2 {
		v = math.Round(v)
		return &contracts.MetricV2{Value: &v, Unit: unit}
	}
	denied := func(unit string) *contracts.MetricV2 {
		return &contracts.MetricV2{Unit: unit, MissingReason: "permission_denied"}
	}
	c := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Batteries: []contracts.BatteryConditionV1{}, Storage: []contracts.StorageConditionV1{}}
	if e.profile != 2 {
		c.Batteries = append(c.Batteries, contracts.BatteryConditionV1{ID: "battery-0",
			DesignCapacity: n(e.designMWh, "milliwatt_hours"), FullChargeCapacity: n(e.fullMWh, "milliwatt_hours"), CycleCount: n(e.cycles, "count")})
	}
	switch e.profile {
	case 0:
		if e.rng.Float64() < 0.003 {
			e.mediaErrors++
		}
		temp := math.Round((34+e.cpu*0.2)*10) / 10
		c.Storage = append(c.Storage, contracts.StorageConditionV1{ID: "disk-0", MediaType: "ssd", BusType: "nvme",
			CriticalWarningFlags: n(0, "bitmask"), PowerOnHours: n(e.powerOnHours, "hours"), PercentageUsed: n(e.wear, "percent"),
			AvailableSpare: n(100-e.wear/4, "percent"), AvailableSpareThreshold: n(10, "percent"), MediaErrors: n(e.mediaErrors, "count"),
			ErrorLogEntries: n(0, "count"), UnsafeShutdowns: n(12+e.cycles/40, "count"), TemperatureC: &contracts.MetricV2{Value: &temp, Unit: "celsius"},
			WarningTemperatureMinutes: n(0, "minutes"), CriticalTemperatureMinutes: n(0, "minutes")})
	case 1:
		c.Storage = append(c.Storage, contracts.StorageConditionV1{ID: "disk-0", MediaType: "ssd", BusType: "sata",
			FailurePredicted: denied("flag"), PowerOnHours: denied("hours"), ReallocatedSectors: denied("count"), PendingSectors: denied("count")})
	default:
		if e.rng.Float64() < 0.02 {
			e.reallocated++
		}
		if e.rng.Float64() < 0.01 {
			e.pending = math.Min(64, e.pending+1)
		}
		predicted := 0.0
		if e.reallocated > 60 {
			predicted = 1
		}
		c.Storage = append(c.Storage,
			contracts.StorageConditionV1{ID: "disk-0", MediaType: "ssd", BusType: "sata", FailurePredicted: n(0, "flag"),
				PowerOnHours: n(e.powerOnHours*0.6, "hours"), ReallocatedSectors: n(0, "count"), PendingSectors: n(0, "count")},
			contracts.StorageConditionV1{ID: "disk-1", MediaType: "hdd", BusType: "sata", FailurePredicted: n(predicted, "flag"),
				PowerOnHours: n(e.powerOnHours, "hours"), ReallocatedSectors: n(e.reallocated, "count"), PendingSectors: n(e.pending, "count"),
				UncorrectableSectors: n(math.Floor(e.pending/4), "count")})
	}
	return c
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
