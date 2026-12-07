package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

type serviceInference struct {
	queue  chan inferenceSample
	cancel context.CancelFunc
	done   chan struct{}
	next   time.Time
	// drives holds one slot per UTC day for each hard disk and NVMe drive,
	// at most contracts.MaxConditionStorageV1 drives.
	drives    map[health.Drive]*[contracts.FeatureWindowDays]health.DriveReading
	latestDay time.Time
}

func startServiceInference(ctx context.Context, config *inferenceConfig, store *identityStore, deployment string, run inferenceRunner, logf func(string, ...any)) *serviceInference {
	if config == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	worker := &serviceInference{
		queue: make(chan inferenceSample, 1), cancel: cancel, done: make(chan struct{}),
		drives: map[health.Drive]*[contracts.FeatureWindowDays]health.DriveReading{},
	}
	loggedRun := func(ctx context.Context, req inferenceRequest) (inferenceResult, error) {
		result, err := run(ctx, req)
		if err != nil {
			logf("endpoint inference unavailable: %s", inferenceFailureCode(err))
		}
		return result, err
	}
	go func() {
		defer close(worker.done)
		active := *config
		if active.StagedEvaluationFile != "" {
			active = activateStagedModel(ctx, active, store, deployment, run, logf)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case sample := <-worker.queue:
				if ctx.Err() != nil {
					return
				}
				prediction := predictSample(ctx, active, sample, time.Now().UTC(), loggedRun)
				if data, err := json.Marshal(prediction); err == nil && ctx.Err() == nil {
					logf("endpoint inference: %s", data)
				}
			}
		}
	}()
	return worker
}

func (w *serviceInference) close() {
	if w != nil {
		w.cancel()
		<-w.done
	}
}

// observe runs on the sampling goroutine. It keeps one slot per UTC day for
// each drive and copies at most seven records per drive per job. A full queue
// never stalls telemetry.
func (w *serviceInference) observe(payload contracts.TelemetryV2, digest string, now time.Time) {
	if w == nil {
		return
	}
	at := payload.CollectedAt
	day := at.UTC().Truncate(24 * time.Hour)
	if day.Before(w.latestDay) || at.After(now) {
		return
	}
	windowStart := day.AddDate(0, 0, -(contracts.FeatureWindowDays - 1))
	if day.After(w.latestDay) {
		w.forgetDrivesBefore(windowStart)
	}
	w.latestDay = day
	index := (day.Unix()/86400%contracts.FeatureWindowDays + contracts.FeatureWindowDays) % contracts.FeatureWindowDays
	for _, o := range health.DriveReadingsFromTelemetry(payload) {
		ring := w.drives[o.Drive]
		if ring == nil {
			if len(w.drives) >= contracts.MaxConditionStorageV1 {
				w.forgetDrivesBefore(windowStart)
			}
			if len(w.drives) >= contracts.MaxConditionStorageV1 {
				continue
			}
			ring = new([contracts.FeatureWindowDays]health.DriveReading)
			w.drives[o.Drive] = ring
		}
		slot := &ring[index]
		if slot.ObservedAt.UTC().Truncate(24*time.Hour) != day {
			*slot = o.Reading
		} else if !at.Before(slot.ObservedAt) {
			// CT03 keeps the latest non-null reading per counter in each UTC day.
			version, _ := o.Drive.FeatureVersion()
			names, _ := contracts.FeatureCountersV1(version)
			for i := range names {
				if v := o.Reading.Counters.CounterV1(version, i); v != nil {
					slot.Counters.SetCounterV1(version, i, v)
				}
			}
			slot.ObservedAt = at
		}
	}
	if now.Before(w.next) {
		return
	}
	var observations []health.DriveObservation
	for drive, ring := range w.drives {
		for _, r := range ring {
			if !r.ObservedAt.IsZero() && !r.ObservedAt.Before(windowStart) {
				observations = append(observations, health.DriveObservation{Drive: drive, Reading: r})
			}
		}
	}
	select {
	case w.queue <- inferenceSample{deviceID: payload.DeviceID, digest: digest, at: at, observations: observations}:
		w.next = now.Add(inferenceCadence)
	default:
	}
}

// forgetDrivesBefore drops drives with no slot on or after windowStart, such
// as a removed USB disk, so a new drive can take its place.
func (w *serviceInference) forgetDrivesBefore(windowStart time.Time) {
	for drive, ring := range w.drives {
		stale := true
		for _, r := range ring {
			if !r.ObservedAt.Before(windowStart) {
				stale = false
				break
			}
		}
		if stale {
			delete(w.drives, drive)
		}
	}
}
