-- Installer onboarding: administrators save the controller origins once and
-- create installers whose multi-use key an endpoint exchanges for an ordinary
-- one-use bootstrap token. Only the key's SHA-256 is stored. Each exchange
-- inserts a bootstrap_tokens row with issuer 'device-audit:installer' and the
-- installer ID as subject, so admission provenance stays in one table.
CREATE TABLE enrollment_settings (
    deployment_id text PRIMARY KEY REFERENCES controller_deployments(deployment_id),
    origins jsonb NOT NULL CHECK (jsonb_typeof(origins) = 'array' AND jsonb_array_length(origins) BETWEEN 1 AND 8),
    ca_pem text CHECK (ca_pem IS NULL OR octet_length(ca_pem) BETWEEN 1 AND 16384),
    updated_by_issuer text NOT NULL CHECK (updated_by_issuer <> ''),
    updated_by_subject text NOT NULL CHECK (updated_by_subject <> ''),
    updated_at timestamptz NOT NULL
);

CREATE TABLE enrollment_installers (
    deployment_id text NOT NULL REFERENCES controller_deployments(deployment_id),
    id text NOT NULL CHECK (id ~ '^[a-f0-9]{32}$'),
    label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 64),
    device_prefix text NOT NULL CHECK (device_prefix ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    key_sha256 bytea NOT NULL CHECK (octet_length(key_sha256) = 32),
    max_uses integer NOT NULL CHECK (max_uses BETWEEN 1 AND 10000),
    uses integer NOT NULL DEFAULT 0 CHECK (uses >= 0 AND uses <= max_uses),
    created_by_issuer text NOT NULL CHECK (created_by_issuer <> ''),
    created_by_subject text NOT NULL CHECK (created_by_subject <> ''),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoked_by_subject text,
    PRIMARY KEY (deployment_id, id),
    UNIQUE (deployment_id, key_sha256),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '30 days'),
    CHECK ((revoked_at IS NULL) = (revoked_by_subject IS NULL)),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);
