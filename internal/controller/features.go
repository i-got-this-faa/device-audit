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
// sequence. SMART counters are read separately by payloadSMARTReader.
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

// DeviceFeatures is a controller-built CT03 vector with what it was built from.
// The vector names the feature version and its window dates. SamplesRead and
// LastSequence let a caller see which persisted evidence the window held; they
// are not a wire contract, and no endpoint serves this yet.
type DeviceFeatures struct {
	DeploymentID string
	DeviceID     string
	Vector       contracts.FeatureVectorV1
	// SamplesRead counts persisted samples with collected_at inside the window.
	SamplesRead int
	// LastSequence is the highest evidence sequence read, or 0 for none.
	LastSequence uint64
}

// BuildDeviceFeatures reads one device's persisted samples for the seven UTC
// days ending on the day of asOf and runs the same health.Preprocess the
// endpoint runs. A sample collected after asOf is never read, whatever order
// it arrived in. Missing counters stay missing: telemetry v2 holds no SMART
// counter, so every persisted window gives an incomplete vector today.
func BuildDeviceFeatures(ctx context.Context, evidence featureEvidence, deviceID string, asOf time.Time) (DeviceFeatures, error) {
	return buildDeviceFeatures(ctx, evidence, deviceID, asOf, func(r evidenceRef) health.SMARTReading {
		return health.SMARTReading{ObservedAt: r.CollectedAt}
	})
}

// buildDeviceFeatures takes the reference-to-reading step as a parameter so a
// test can supply known counters. Persisted telemetry v2 carries none, so
// production reads every counter as not observed.
func buildDeviceFeatures(ctx context.Context, evidence featureEvidence, deviceID string, asOf time.Time, read func(evidenceRef) health.SMARTReading) (DeviceFeatures, error) {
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
	readings := make([]health.SMARTReading, len(refs))
	for i, ref := range refs {
		readings[i] = read(ref)
		result.LastSequence = max(result.LastSequence, ref.Sequence)
	}
	if result.Vector, err = health.Preprocess(asOf, readings); err != nil {
		return DeviceFeatures{}, err
	}
	return result, nil
}

// FeatureEvidence reads only the collection time and sequence of one device's
// samples in one query. It does not decode payloads: 37,000 decoded payloads
// cost seconds and 450 MB for a 15 s sampler's week. payloadSMARTReader decodes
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

// payloadSMARTReader decodes, for each UTC day in the feature window, the
// latest sample whose condition.v1 block reports a hard disk, and reads that
// disk's counters. A later sample of the same day without a hard disk does
// not displace it. Preprocess keeps each day's latest reading, so the other
// samples need no decoding. Every other sample reads as not observed.
func (s *PostgresRepository) payloadSMARTReader(ctx context.Context, q dbQueryer, deviceID string, asOf time.Time) (func(evidenceRef) health.SMARTReading, error) {
	asOf = asOf.UTC()
	end := time.Date(asOf.Year(), asOf.Month(), asOf.Day(), 0, 0, 0, 0, time.UTC)
	from := end.AddDate(0, 0, -(contracts.FeatureWindowDays - 1))
	to := asOf.Truncate(time.Microsecond).Add(time.Microsecond)
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT ON (date_trunc('day', collected_at AT TIME ZONE 'UTC')) sequence, payload_bytes
		FROM device_evidence
		WHERE deployment_id=$1 AND device_id=$2 AND collected_at >= $3 AND collected_at < $4
		AND convert_from(payload_bytes, 'UTF8')::jsonb @@ '$.condition.storage[*].media_type == "hdd"'
		ORDER BY date_trunc('day', collected_at AT TIME ZONE 'UTC'), collected_at DESC, sequence DESC`, s.deploymentID, deviceID, from, to)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	readings := map[uint64]health.SMARTReading{}
	for rows.Next() {
		var seq uint64
		var payload []byte
		if err := rows.Scan(&seq, &payload); err != nil {
			return nil, repositoryUnavailable(err)
		}
		var telemetry contracts.TelemetryV2
		if err := json.Unmarshal(payload, &telemetry); err != nil {
			return nil, repositoryUnavailable(fmt.Errorf("stored sample %d: invalid telemetry payload", seq))
		}
		readings[seq] = health.ReadingFromTelemetry(telemetry)
	}
	if err := rows.Err(); err != nil {
		return nil, repositoryUnavailable(err)
	}
	return func(r evidenceRef) health.SMARTReading {
		if reading, ok := readings[r.Sequence]; ok {
			reading.ObservedAt = r.CollectedAt
			return reading
		}
		return health.SMARTReading{ObservedAt: r.CollectedAt}
	}, nil
}
