-- Deduplicate repeated observations of the same boot. The source evidence
-- owns the lifetime of this projection.
CREATE TABLE windows_startups (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    started_at timestamptz NOT NULL,
    sequence bigint NOT NULL,
    duration_ms bigint CHECK (duration_ms BETWEEN 1 AND 86400000),
    restart text NOT NULL CHECK (restart IN ('unknown', 'unclean')),
    PRIMARY KEY (deployment_id, device_id, started_at),
    FOREIGN KEY (deployment_id, device_id, sequence)
        REFERENCES device_evidence(deployment_id, device_id, sequence) ON DELETE CASCADE
);
CREATE INDEX windows_startups_by_time ON windows_startups (deployment_id, started_at);
