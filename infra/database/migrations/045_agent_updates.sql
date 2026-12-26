-- Endpoint agents update themselves to a signed release that is approved here.
-- No policy row means automatic: the controller's own version is approved.
CREATE TABLE agent_update_policy (
    deployment_id text PRIMARY KEY REFERENCES controller_deployments(deployment_id),
    automatic boolean NOT NULL,
    approved_version text CHECK (length(approved_version) BETWEEN 1 AND 64),
    -- Failures before this time no longer count.
    resumed_at timestamptz,
    changed_at timestamptz NOT NULL,
    changed_by_issuer text NOT NULL,
    changed_by_subject text NOT NULL
);
-- Devices whose agent can update itself, by their latest check.
CREATE TABLE agent_update_devices (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    checked_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, device_id),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);
CREATE TABLE agent_updates (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    version text NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
    attempt_id text NOT NULL CHECK (attempt_id ~ '^[a-f0-9]{32}$'),
    state text NOT NULL CHECK (state IN ('offered', 'installing', 'installed', 'failed')),
    reason text CHECK (reason IN ('untrusted', 'storage', 'start_failed', 'interrupted')),
    changed_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, device_id, version),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id),
    CHECK ((state = 'failed') = (reason IS NOT NULL))
);
