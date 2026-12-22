package controller

import (
	"context"
	"database/sql"
	"errors"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/federated"
)

// ConsoleFederated gives the console read-only access to stored federated
// rounds (WEB04 #49). It reads the same records as the coordinator and never
// returns update weights.
func (s *PostgresRepository) ConsoleFederated() webconsole.FederatedReader {
	return consoleFederated{s}
}

type consoleFederated struct{ repository *PostgresRepository }

// FederatedRounds pages rounds newest first by (opened_at, round_id). The
// cursor is the last round ID of the previous page.
func (c consoleFederated) FederatedRounds(ctx context.Context, after string, limit int) ([]webconsole.FederatedRoundSummary, string, error) {
	s := c.repository
	if limit < 1 || limit > 100 {
		return nil, "", errors.New("invalid round page size")
	}
	if after != "" && !repositoryIDPattern.MatchString(after) {
		return nil, "", webconsole.ErrFederatedCursorInvalid
	}
	const query = `SELECT r.round_id, r.status, r.base_model_version, r.candidate_id, r.opened_at, r.deadline,
			jsonb_array_length(r.record->'participants'),
			(SELECT count(*) FROM federated_round_participants p WHERE p.deployment_id=r.deployment_id AND p.round_id=r.round_id AND p.accepted_at IS NOT NULL)
		FROM federated_rounds r
		WHERE r.deployment_id=$1 AND ($2 = '' OR (r.opened_at, r.round_id) < (SELECT c.opened_at, c.round_id FROM federated_rounds c WHERE c.deployment_id=$1 AND c.round_id=$2))
		ORDER BY r.opened_at DESC, r.round_id DESC LIMIT $3`
	if after != "" {
		var exists bool
		if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM federated_rounds WHERE deployment_id=$1 AND round_id=$2)`, s.deploymentID, after).Scan(&exists); err != nil {
			return nil, "", repositoryUnavailable(err)
		}
		if !exists {
			return nil, "", webconsole.ErrFederatedCursorInvalid
		}
	}
	rows, err := s.db.QueryContext(ctx, query, s.deploymentID, after, limit+1)
	if err != nil {
		return nil, "", repositoryUnavailable(err)
	}
	defer rows.Close()
	var out []webconsole.FederatedRoundSummary
	for rows.Next() {
		var r webconsole.FederatedRoundSummary
		var status string
		if err := rows.Scan(&r.RoundID, &status, &r.BaseModelVersion, &r.CandidateID, &r.OpenedAt, &r.Deadline, &r.Listed, &r.Admitted); err != nil {
			return nil, "", repositoryUnavailable(err)
		}
		r.Status, r.OpenedAt, r.Deadline = federated.RoundStatus(status), r.OpenedAt.UTC(), r.Deadline.UTC()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, "", repositoryUnavailable(err)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = out[limit-1].RoundID
	}
	return out, next, nil
}

// FederatedRound reads one round and each later stage. A stage with no
// record is nil; a stage whose stored record fails its integrity check makes
// the whole round denied, so no unverified metric or decision is shown.
func (c consoleFederated) FederatedRound(ctx context.Context, roundID string) (webconsole.FederatedRoundSnapshot, error) {
	s := c.repository
	var snapshot webconsole.FederatedRoundSnapshot
	// Round closes a round whose deadline passed, as every coordinator read does.
	record, err := s.Round(ctx, roundID)
	if err != nil {
		return snapshot, err
	}
	snapshot.Record = record
	updates, err := s.AcceptedUpdates(ctx, roundID)
	if errors.Is(err, federated.ErrUpdateCorrupt) {
		return snapshot, webconsole.ErrFederatedEvidenceDenied
	}
	if err != nil {
		return snapshot, err
	}
	for _, u := range updates {
		snapshot.Updates = append(snapshot.Updates, webconsole.FederatedUpdateSummary{DeviceID: u.DeviceID, Sequence: u.Sequence,
			SampleCount: u.SampleCount, AcceptedAt: u.AcceptedAt})
	}
	participantIDs := make([]string, 0, len(record.Round.Participants))
	for _, p := range record.Round.Participants {
		participantIDs = append(participantIDs, p.DeviceID)
	}
	if names, err := s.DeviceNames(ctx, participantIDs); err == nil {
		snapshot.DeviceNames = names
	}
	aggregation, err := s.Aggregation(ctx, roundID)
	switch {
	case errors.Is(err, ErrRepositoryNotFound):
		return snapshot, nil
	case errors.Is(err, federated.ErrAggregationCorrupt):
		return snapshot, webconsole.ErrFederatedEvidenceDenied
	case err != nil:
		return snapshot, err
	}
	snapshot.Aggregation = &aggregation
	if aggregation.Status != federated.AggregationSucceeded || aggregation.CandidateModelVersion == "" {
		return snapshot, nil
	}
	version := aggregation.CandidateModelVersion
	evaluation, err := s.ModelEvaluation(ctx, version)
	if err := stageError(err); err != nil {
		return snapshot, err
	}
	if err == nil {
		if evaluation.ArtifactSHA256 != aggregation.CandidateModelSHA256 {
			return snapshot, webconsole.ErrFederatedEvidenceDenied
		}
		snapshot.Evaluation = &evaluation
	}
	promotion, err := s.ModelPromotion(ctx, version)
	if err := stageError(err); err != nil {
		return snapshot, err
	}
	if err == nil {
		if promotion.ArtifactSHA256 != aggregation.CandidateModelSHA256 || snapshot.Evaluation == nil || promotion.EvaluationSHA256 != snapshot.Evaluation.EvaluationSHA256 {
			return snapshot, webconsole.ErrFederatedEvidenceDenied
		}
		snapshot.Promotion = &promotion
	}
	return snapshot, nil
}

// stageError maps a stage read error: nil for success or an absent record,
// denied for a failed digest check, otherwise the error itself.
func stageError(err error) error {
	switch {
	case err == nil, errors.Is(err, ErrRepositoryNotFound), errors.Is(err, sql.ErrNoRows):
		return nil
	case errors.Is(err, ErrModelArtifactCorrupt):
		return webconsole.ErrFederatedEvidenceDenied
	}
	return err
}
