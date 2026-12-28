package controller

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/i-got-this-faa/device-audit/internal/version"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type agentVersionRepository interface {
	RecordAgentVersion(context.Context, string, string) error
}

// recordAgentVersion saves the version an admitted device sent with accepted
// evidence. The evidence is already committed, so a failure here is logged and
// the next report tries again.
func recordAgentVersion(r *http.Request, cfg MeshConfig, deviceID string) {
	repo, ok := cfg.Repository.(agentVersionRepository)
	reported := r.Header.Get(contracts.AgentVersionHeader)
	if !ok || !version.Valid(reported) {
		return
	}
	if err := repo.RecordAgentVersion(r.Context(), deviceID, reported); err != nil {
		cfg.Logger.LogAttrs(r.Context(), slog.LevelWarn, "agent version was not recorded",
			slog.String("device_id", deviceID), slog.String("error", err.Error()))
	}
}

// RecordAgentVersion writes only when the device's version changes. A report
// from the new version is the proof that an update worked.
func (s *PostgresRepository) RecordAgentVersion(ctx context.Context, deviceID, reported string) error {
	if !repositoryIDPattern.MatchString(deviceID) || !version.Valid(reported) {
		return &RepositoryRejection{Reason: contracts.EnvelopeRejectionInvalidPayload}
	}
	_, err := s.db.ExecContext(ctx, `WITH updated AS (UPDATE agent_updates SET state='installed', reason=NULL, changed_at=clock_timestamp()
		  WHERE deployment_id=$1 AND device_id=$2 AND version=$3 AND state<>'installed')
		INSERT INTO device_agents (deployment_id, device_id, version, since)
		VALUES ($1, $2, $3, clock_timestamp())
		ON CONFLICT (deployment_id, device_id) DO UPDATE SET version=EXCLUDED.version, since=EXCLUDED.since
		WHERE device_agents.version<>EXCLUDED.version`, s.deploymentID, deviceID, reported)
	if err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}
