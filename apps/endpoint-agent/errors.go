package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/telemetry"
)

const (
	errorPositionsFile       = "error-positions.state"
	errorPositionsTempFile   = "error-positions.state.tmp"
	errorPositionsVersion    = "device-audit.endpoint-error-positions.v1"
	serviceErrorPollInterval = 5 * time.Minute
)

// errorPositionsState holds the last examined event-log record per log. It is
// local read state, not a secret, receipt or evidence.
type errorPositionsState struct {
	SchemaVersion string                             `json:"schema_version"`
	Positions     map[string]telemetry.EventPosition `json:"positions"`
}

func encodeErrorPositions(positions map[string]telemetry.EventPosition) []byte {
	body, _ := json.Marshal(errorPositionsState{SchemaVersion: errorPositionsVersion, Positions: positions})
	return checksummed(body)
}

func decodeErrorPositions(data []byte) (map[string]telemetry.EventPosition, error) {
	body, ok := verifyChecksum(data)
	if !ok {
		return nil, errors.New("error position state checksum failed")
	}
	var state errorPositionsState
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&state) != nil || decoder.More() || state.SchemaVersion != errorPositionsVersion || state.Positions == nil {
		return nil, errors.New("invalid error position state")
	}
	for log := range state.Positions {
		if log != telemetry.LogSystem && log != telemetry.LogApplication {
			return nil, errors.New("error position state names an unselected log")
		}
	}
	return state.Positions, nil
}

// loadErrorPositions returns the saved positions. A missing file is the first
// poll. Damaged state fails closed so it is never silently reset.
func (s *identityStore) loadErrorPositions() (map[string]telemetry.EventPosition, error) {
	data, err := s.read(errorPositionsFile)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]telemetry.EventPosition{}, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeErrorPositions(data)
}

// collectErrorEvidence writes one error-evidence batch to out and only then
// commits the new positions. A failed write leaves the saved positions, so the
// next poll returns the same records. A crash after the write and before the
// commit can return them again. Consumers deduplicate on log, record_id and
// time_created, because a cleared or replaced log reuses record IDs.
func (s *identityStore) collectErrorEvidence(ctx context.Context, collector telemetry.ErrorCollector, out io.Writer) error {
	saved, err := s.loadErrorPositions()
	if err != nil {
		return err
	}
	batch, err := collector.Collect(ctx, saved)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(batch)
	if err != nil {
		return errors.New("encode error evidence")
	}
	if _, err := out.Write(append(encoded, '\n')); err != nil {
		return errors.New("write error evidence")
	}
	return s.replace(errorPositionsFile, errorPositionsTempFile, encodeErrorPositions(batch.Positions(saved)))
}

// serviceErrorPoller periodically polls Windows System/Application error logs
// for the service pipeline and returns bounded digest-only ErrorSummaryV1
// records plus a commit callback. Callers invoke commit only after the signed
// telemetry envelope carrying those summaries is durably spooled, so a spool
// failure never advances error-positions.state past unread events.
type serviceErrorPoller struct {
	store     *identityStore
	collector telemetry.ErrorCollector
	interval  time.Duration
	deadline  time.Duration
	now       func() time.Time

	polled       bool
	lastPoll     time.Time
	stateErrSent bool
	readErrSent  bool
}

func newServiceErrorPoller(store *identityStore, collector telemetry.ErrorCollector) *serviceErrorPoller {
	return &serviceErrorPoller{
		store:     store,
		collector: collector,
		interval:  serviceErrorPollInterval,
		deadline:  telemetry.DefaultSensorDeadline,
		now:       time.Now,
	}
}

func (p *serviceErrorPoller) poll(ctx context.Context, logf func(string, ...any)) ([]contracts.ErrorSummaryV1, func() error) {
	if p == nil || p.store == nil || p.collector.Reader == nil {
		return nil, nil
	}
	now := p.now
	if now == nil {
		now = time.Now
	}
	interval := p.interval
	if interval <= 0 {
		interval = serviceErrorPollInterval
	}
	at := now()
	if p.polled && at.Sub(p.lastPoll) < interval {
		return nil, nil
	}
	p.polled, p.lastPoll = true, at

	saved, err := p.store.loadErrorPositions()
	if err != nil {
		if !p.stateErrSent && logf != nil {
			p.stateErrSent = true
			logf("error position state unreadable; scheduled error collection paused")
		}
		return nil, nil
	}
	deadline := p.deadline
	if deadline <= 0 || deadline > telemetry.MaxSensorDeadline {
		deadline = telemetry.DefaultSensorDeadline
	}
	pollCtx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	batch, err := p.collector.Collect(pollCtx, saved)
	if err != nil {
		if !p.readErrSent && logf != nil {
			p.readErrSent = true
			logf("scheduled error collection failed; telemetry continues without error summaries")
		}
		return nil, nil
	}
	hasNext := false
	for _, l := range batch.Logs {
		if l.Next != nil {
			hasNext = true
			break
		}
	}
	if !hasNext {
		return nil, nil
	}
	next := batch.Positions(saved)
	summaries := telemetry.SummarizeErrorBatch(batch)
	commit := func() error {
		return p.store.replace(errorPositionsFile, errorPositionsTempFile, encodeErrorPositions(next))
	}
	return summaries, commit
}
