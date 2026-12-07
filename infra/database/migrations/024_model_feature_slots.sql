-- #356: per-feature-version active and candidate model slots so a deployment
-- can simultaneously run evaluated models for distinct feature versions
-- (e.g. hdd-smart-7d.v1 and nvme-health-7d.v1) without overwriting one another.
CREATE TABLE model_feature_references (
    deployment_id text NOT NULL REFERENCES controller_deployments(deployment_id),
    feature_version text NOT NULL CHECK (feature_version ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    slot text NOT NULL CHECK (slot IN ('active', 'candidate')),
    model_version text NOT NULL,
    artifact_sha256 bytea NOT NULL,
    approved_version text GENERATED ALWAYS AS (CASE WHEN slot = 'active' THEN model_version END) STORED,
    set_at timestamptz NOT NULL,
    actor_issuer text NOT NULL CHECK (length(actor_issuer) BETWEEN 1 AND 2048),
    actor_subject text NOT NULL CHECK (length(actor_subject) BETWEEN 1 AND 255),
    PRIMARY KEY (deployment_id, feature_version, slot),
    FOREIGN KEY (deployment_id, model_version, artifact_sha256)
        REFERENCES model_artifacts(deployment_id, model_version, artifact_sha256),
    FOREIGN KEY (deployment_id, approved_version, artifact_sha256)
        REFERENCES model_approvals(deployment_id, model_version, artifact_sha256)
);

-- Backfill any existing model_references rows into model_feature_references.
INSERT INTO model_feature_references (
    deployment_id, feature_version, slot, model_version, artifact_sha256,
    set_at, actor_issuer, actor_subject
)
SELECT r.deployment_id, a.manifest->>'feature_version', r.slot, r.model_version,
       r.artifact_sha256, r.set_at, r.actor_issuer, r.actor_subject
FROM model_references r
JOIN model_artifacts a
  ON a.deployment_id = r.deployment_id
 AND a.model_version = r.model_version
 AND a.artifact_sha256 = r.artifact_sha256
ON CONFLICT (deployment_id, feature_version, slot) DO NOTHING;
