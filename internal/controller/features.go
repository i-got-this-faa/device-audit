package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/health"
)

// evidenceRef is when one persisted sample was collected and its evidence
// sequence. Drive counters are read separately by payloadDriveReader.
type evidenceRef struct {
	Sequence    uint64
	CollectedAt time.Time
}

// featureEvidence is the persisted-evidence read a feature window needs.
// PostgresRepository implements it.
type featureEvidence interface {
	// FeatureEvidence returns one device's sample references with from <= collected_at < to.
	FeatureEvidence(ctx context.Context, deviceID string, from, to time.Time) (deploymentID string, refs []evidenceRef, err error)
}

// DeviceFeatures is the controller-built per-drive vectors with what they were
// built from. Each vector names its feature version and window dates. Vector is
// the hdd-smart-7d.v1 vector the active HDD model scores (health.HDDModelFeatures).
// SamplesRead and
// LastSequence let a caller see which persisted evidence the window held; they
// are not a wire contract, and no endpoint serves this yet.
type DeviceFeatures struct {
	DeploymentID string
	DeviceID     string
	Vector       contracts.FeatureVectorV1
	// Drives holds one vector per hard disk and NVMe drive, ordered by drive ID.
	Drives []health.DriveFeatures
	// SamplesRead counts persisted samples with collected_at inside the window.
	SamplesRead int
	// LastSequence is the highest evidence sequence read, or 0 for none.
	LastSequence uint64
}

// BuildDeviceFeatures reads one device's persisted sample references for the
// seven UTC days ending on the day of asOf and runs the same preprocessing the
// endpoint runs. A sample collected after asOf is never read, whatever order
// it arrived in. It decodes no payload, so every drive counter stays missing
// and Drives is empty; EvaluateDeviceHealth reads counters with
// payloadDriveReader.
func BuildDeviceFeatures(ctx context.Context, evidence featureEvidence, deviceID string, asOf time.Time) (DeviceFeatures, error) {
	return buildDeviceFeatures(ctx, evidence, deviceID, asOf, func(evidenceRef) []health.DriveObservation { return nil })
}

// buildDeviceFeatures takes the reference-to-drive-readings step as a parameter
// so a test can supply known counters.
func buildDeviceFeatures(ctx context.Context, evidence featureEvidence, deviceID string, asOf time.Time, read func(evidenceRef) []health.DriveObservation) (DeviceFeatures, error) {
	asOf = asOf.UTC()
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	from := end.AddDate(0, 0, -(contracts.FeatureWindowDays - 1))
	// The window excludes its end, in microseconds. Add one to keep asOf.
	to := asOf.Truncate(time.Microsecond).Add(time.Microsecond)

	deploymentID, refs, err := evidence.FeatureEvidence(ctx, deviceID, from, to)
	if err != nil {
		return DeviceFeatures{}, fmt.Errorf("read feature window: %w", err)
	}
	result := DeviceFeatures{DeploymentID: deploymentID, DeviceID: deviceID, SamplesRead: len(refs)}
	var observations []health.DriveObservation
	for _, ref := range refs {
		observations = append(observations, read(ref)...)
		result.LastSequence = max(result.LastSequence, ref.Sequence)
	}
	if result.Drives, err = health.PreprocessDrives(asOf, observations); err != nil {
		return DeviceFeatures{}, err
	}
	if result.Vector, err = health.HDDModelFeatures(asOf, result.Drives); err != nil {
		return DeviceFeatures{}, err
	}
	return result, nil
}

// FeatureEvidence reads only the collection time and sequence of one device's
// samples in one query. It does not decode payloads: 37,000 decoded payloads
// cost seconds and 450 MB for a 15 s sampler's week. payloadDriveReader decodes
// only each day's latest sample.
// An unknown device is ErrRepositoryNotFound, not an empty window.
func (s *PostgresRepository) FeatureEvidence(ctx context.Context, deviceID string, from, to time.Time) (string, []evidenceRef, error) {
	return s.featureEvidence(ctx, s.db, deviceID, from, to)
}

type txFeatureEvidence struct {
	repo *PostgresRepository
	q    dbQueryer
}

func (t txFeatureEvidence) FeatureEvidence(ctx context.Context, deviceID string, from, to time.Time) (string, []evidenceRef, error) {
	return t.repo.featureEvidence(ctx, t.q, deviceID, from, to)
}

func (s *PostgresRepository) featureEvidence(ctx context.Context, q dbQueryer, deviceID string, from, to time.Time) (string, []evidenceRef, error) {
	from, to = from.UTC().Truncate(time.Microsecond), to.UTC().Truncate(time.Microsecond)
	if !repositoryIDPattern.MatchString(deviceID) || !from.Before(to) || to.Sub(from) > contracts.TelemetryHistoryWindowMaxV1 {
		return "", nil, ErrDeviceStateInvalid
	}
	var exists bool
	if err := q.QueryRowContext(ctx, `SELECT true FROM device_enrollments WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, deviceID).Scan(&exists); err != nil {
		return "", nil, repositoryReadError(err)
	}
	rows, err := q.QueryContext(ctx, `SELECT sequence, collected_at FROM device_evidence
		WHERE deployment_id=$1 AND device_id=$2 AND collected_at >= $3 AND collected_at < $4
		ORDER BY collected_at, sequence`, s.deploymentID, deviceID, from, to)
	if err != nil {
		return "", nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	var refs []evidenceRef
	for rows.Next() {
		var ref evidenceRef
		if err := rows.Scan(&ref.Sequence, &ref.CollectedAt); err != nil {
			return "", nil, repositoryUnavailable(err)
		}
		ref.CollectedAt = ref.CollectedAt.UTC()
		refs = append(refs, ref)
	}
	if err := rows.Err(); err != nil {
		return "", nil, repositoryUnavailable(err)
	}
	return s.deploymentID, refs, nil
}

// payloadDriveReader decodes condition.v1 storage elements for HDD and NVMe
// drives within the 7-day UTC feature window and folds each (UTC day, drive)
// to the latest non-null reading per counter. Extracting individual storage
// elements via LATERAL jsonb_array_elements guarantees that a later NVMe-only
// or partial sample on the same day never shadows another drive or an earlier
// non-null counter reading, preserving exact CT03 parity with the endpoint.
func (s *PostgresRepository) payloadDriveReader(ctx context.Context, q dbQueryer, deviceID string, asOf time.Time) (func(evidenceRef) []health.DriveObservation, error) {
	asOf = asOf.UTC()
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	from := end.AddDate(0, 0, -(contracts.FeatureWindowDays - 1))
	to := asOf.Truncate(time.Microsecond).Add(time.Microsecond)
	rows, err := q.QueryContext(ctx, `SELECT e.sequence, e.collected_at, elem
		FROM device_evidence e
		CROSS JOIN LATERAL (
			SELECT convert_from(e.payload_bytes, 'UTF8')::jsonb -> 'condition' -> 'storage' AS storage
		) s
		CROSS JOIN LATERAL jsonb_array_elements(
			CASE WHEN jsonb_typeof(s.storage) = 'array' THEN s.storage ELSE '[]'::jsonb END
		) AS elem
		WHERE e.deployment_id=$1 AND e.device_id=$2 AND e.collected_at >= $3 AND e.collected_at < $4
		AND (elem ->> 'media_type' = 'hdd' OR elem ->> 'bus_type' = 'nvme')
		ORDER BY e.collected_at, e.sequence`, s.deploymentID, deviceID, from, to)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	type dayDriveKey struct {
		day   time.Time
		drive health.Drive
	}
	type mergedDay struct {
		seq uint64
		obs health.DriveObservation
	}
	merged := map[dayDriveKey]*mergedDay{}
	for rows.Next() {
		var seq uint64
		var collectedAt time.Time
		var elemRaw []byte
		if err := rows.Scan(&seq, &collectedAt, &elemRaw); err != nil {
			return nil, repositoryUnavailable(err)
		}
		var storage contracts.StorageConditionV1
		if err := json.Unmarshal(elemRaw, &storage); err != nil {
			return nil, repositoryUnavailable(fmt.Errorf("stored sample %d: invalid storage condition", seq))
		}
		at := collectedAt.UTC()
		obsList := health.DriveReadingsFromTelemetry(contracts.TelemetryV2{
			CollectedAt: at,
			Condition:   &contracts.ConditionV1{Storage: []contracts.StorageConditionV1{storage}},
		})
		day := time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
		for _, obs := range obsList {
			key := dayDriveKey{day: day, drive: obs.Drive}
			cur := merged[key]
			if cur == nil {
				copied := obs
				merged[key] = &mergedDay{seq: seq, obs: copied}
				continue
			}
			version, _ := obs.Drive.FeatureVersion()
			names, _ := contracts.FeatureCountersV1(version)
			for i := range names {
				if v := obs.Reading.Counters.CounterV1(version, i); v != nil {
					cur.obs.Reading.Counters.SetCounterV1(version, i, v)
				}
			}
			cur.obs.Reading.ObservedAt = at
			cur.seq = seq
		}
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	readings := map[uint64][]health.DriveObservation{}
	for _, item := range merged {
		readings[item.seq] = append(readings[item.seq], item.obs)
	}
	return func(r evidenceRef) []health.DriveObservation {
		return readings[r.Sequence]
	}, nil
}
