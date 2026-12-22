-- The component ID here is the library key digest, never a device-local ID.
CREATE TABLE manual_component_prices (
    deployment_id text NOT NULL REFERENCES controller_deployments(deployment_id),
    component_key text NOT NULL CHECK (component_key ~ '^[0-9a-f]{64}$'),
    market text NOT NULL CHECK (market IN ('IN', 'US', 'GB', 'DE')),
    amount_minor bigint NOT NULL CHECK (amount_minor BETWEEN 1 AND 100000000000),
    note text NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    set_by_issuer text NOT NULL,
    set_by_subject text NOT NULL,
    set_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, market, component_key)
);
