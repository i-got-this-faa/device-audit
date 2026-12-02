package telemetry

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// ConditionInterval is the shortest gap between two condition reads. Battery
// capacity, cycle counts and SMART or NVMe counters change over days, so a
// sampling loop reuses the last block between reads. A payload's condition
// block can therefore be up to this much older than its collected_at.
const ConditionInterval = 10 * time.Minute

// BatteryProbe is what the platform reader got for one battery device
// interface. Info is the raw BATTERY_INFORMATION; Err is a classified error
// from opening or querying the battery.
type BatteryProbe struct {
	Index int
	Info  []byte
	Err   error
}

// StorageProbe is what the platform reader got for one \\.\PhysicalDriveN.
// Each buffer is the raw IOCTL output; each error is classified. OpenErr is
// set only when the drive exists but opening it was denied. NVMeResponse is
// read only on an NVMe bus and Predict only on other buses.
type StorageProbe struct {
	Index          int
	OpenErr        error
	Descriptor     []byte
	DescriptorErr  error
	SeekPenalty    []byte
	SeekPenaltyErr error
	NVMeResponse   []byte
	NVMeErr        error
	Predict        []byte
	PredictErr     error
}

// StorageBus returns the condition.v1 bus name of a probe's descriptor.
func StorageBus(descriptor []byte, err error) string {
	if err != nil {
		return "unknown"
	}
	bus, err := ParseStorageBusType(descriptor)
	if err != nil {
		return "unknown"
	}
	return StorageBusName(bus)
}

// StorageCondition assembles one drive. NVMe drives get the health-log
// counters; SATA drives get the drive's failure prediction and SMART raw
// counters; other buses get only the failure prediction. A counter family that
// was not attempted for a bus is omitted.
func StorageCondition(p StorageProbe) contracts.StorageConditionV1 {
	s := contracts.StorageConditionV1{ID: fmt.Sprintf("disk-%d", p.Index), MediaType: "unknown", BusType: "unknown"}
	if p.OpenErr != nil {
		s.FailurePredicted = nullMetric(unitFlag, conditionReason(p.OpenErr))
		return s
	}
	s.BusType = StorageBus(p.Descriptor, p.DescriptorErr)
	if p.SeekPenaltyErr == nil {
		if seek, err := ParseSeekPenalty(p.SeekPenalty); err == nil {
			s.MediaType = map[bool]string{true: "hdd", false: "ssd"}[seek]
		}
	}
	switch s.BusType {
	case "nvme":
		if p.NVMeErr != nil {
			nvmeNull(&s, conditionReason(p.NVMeErr))
			break
		}
		log, err := ParseNVMeHealthResponse(p.NVMeResponse)
		var health NVMeHealth
		if err == nil {
			health, err = ParseNVMeHealthLog(log)
		}
		if err != nil {
			nvmeNull(&s, ReasonCollectionError)
			break
		}
		health.apply(&s)
	case "sata":
		if p.PredictErr != nil {
			ataNull(&s, conditionReason(p.PredictErr))
			break
		}
		predicted, vendor, err := ParsePredictFailure(p.Predict)
		if err != nil {
			ataNull(&s, ReasonCollectionError)
			break
		}
		applyATA(&s, predicted, vendor)
	default:
		if p.PredictErr != nil {
			s.FailurePredicted = nullMetric(unitFlag, conditionReason(p.PredictErr))
			break
		}
		predicted, _, err := ParsePredictFailure(p.Predict)
		switch {
		case err != nil:
			s.FailurePredicted = nullMetric(unitFlag, ReasonCollectionError)
		case predicted:
			s.FailurePredicted = knownMetric(1, unitFlag)
		default:
			s.FailurePredicted = knownMetric(0, unitFlag)
		}
	}
	return s
}

// ConditionFromProbes assembles and validates a condition.v1 block. Batteries
// that are not system batteries are left out; a battery that could not be read
// is kept with null counters. Both lists are capped at the contract bounds.
func ConditionFromProbes(batteries []BatteryProbe, storage []StorageProbe) (*contracts.ConditionV1, error) {
	c := &contracts.ConditionV1{
		SchemaVersion: contracts.ConditionV1Version,
		Batteries:     []contracts.BatteryConditionV1{},
		Storage:       []contracts.StorageConditionV1{},
	}
	for _, p := range batteries {
		if len(c.Batteries) == contracts.MaxConditionBatteriesV1 {
			break
		}
		id := fmt.Sprintf("battery-%d", p.Index)
		if p.Err != nil {
			c.Batteries = append(c.Batteries, BatteryConditionFailure(id, p.Err))
			continue
		}
		info, err := ParseBatteryInformation(p.Info)
		if err != nil {
			c.Batteries = append(c.Batteries, BatteryConditionFailure(id, err))
			continue
		}
		if !info.SystemBattery() {
			continue
		}
		c.Batteries = append(c.Batteries, BatteryCondition(id, info))
	}
	for _, p := range storage {
		if len(c.Storage) == contracts.MaxConditionStorageV1 {
			break
		}
		c.Storage = append(c.Storage, StorageCondition(p))
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// ConditionReader reads the platform condition block under its own deadline
// and reuses it for Interval. It is safe for concurrent use. A read that is
// still blocked in a system call when its deadline passes is abandoned; no new
// read starts until it returns.
type ConditionReader struct {
	// Read returns nil when the platform reports no condition block.
	Read     func(context.Context) (*contracts.ConditionV1, error)
	Deadline time.Duration
	Interval time.Duration
	Now      func() time.Time

	mu       sync.Mutex
	last     *contracts.ConditionV1
	readAt   time.Time
	read     bool
	inFlight bool
}

// NewConditionReader returns the platform reader with DefaultSensorDeadline
// and ConditionInterval.
func NewConditionReader() *ConditionReader {
	return &ConditionReader{Read: PlatformCondition, Deadline: DefaultSensorDeadline, Interval: ConditionInterval}
}

// Current returns the cached block, or reads a new one when the interval has
// passed. A failed or timed-out read returns nil and the error; the caller
// sends its sample without a condition block and the next read waits for the
// interval. A nil reader returns nil.
func (r *ConditionReader) Current(ctx context.Context) (*contracts.ConditionV1, error) {
	if r == nil || r.Read == nil {
		return nil, nil
	}
	now := r.Now
	if now == nil {
		now = time.Now
	}
	interval := r.Interval
	if interval <= 0 {
		interval = ConditionInterval
	}
	deadline := r.Deadline
	if deadline <= 0 || deadline > MaxSensorDeadline {
		deadline = DefaultSensorDeadline
	}
	r.mu.Lock()
	if r.inFlight || (r.read && now().Sub(r.readAt) < interval) {
		last := r.last
		r.mu.Unlock()
		return last, nil
	}
	r.inFlight, r.read, r.readAt = true, true, now()
	r.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	type outcome struct {
		c   *contracts.ConditionV1
		err error
	}
	done := make(chan outcome, 1)
	// The worker publishes its result and frees the slot in one critical
	// section, before the caller can see the outcome. Only one read runs at
	// a time, so no older read can overwrite a newer one, and a call after
	// the interval always finds the slot free.
	go func() {
		out := outcome{err: errors.New("telemetry: condition reader panicked")}
		defer func() {
			recover()
			r.mu.Lock()
			r.last = out.c
			if out.err != nil {
				r.last = nil
			}
			r.inFlight = false
			r.mu.Unlock()
			done <- out
		}()
		c, err := r.Read(ctx)
		out = outcome{c: c, err: err}
		if err == nil && c != nil {
			if verr := c.Validate(); verr != nil {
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
		return nil, out.err
	}
	return out.c, nil
}
