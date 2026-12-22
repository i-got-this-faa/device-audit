-- Private inventory is independent of evidence, reports and catalog data.
CREATE TABLE hardware_identity (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    snapshot bytea NOT NULL CHECK (octet_length(snapshot) BETWEEN 1 AND 524288),
    comparison jsonb NOT NULL,
    received_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, device_id),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id) ON DELETE CASCADE
);

CREATE TABLE hardware_changes (
    change_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    component_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('installed','removed','replaced')),
    initial boolean NOT NULL,
    seen_at timestamptz NOT NULL,
    FOREIGN KEY (deployment_id, device_id) REFERENCES hardware_identity(deployment_id, device_id) ON DELETE CASCADE
);
CREATE INDEX hardware_changes_by_device ON hardware_changes (deployment_id, device_id, seen_at DESC, change_id DESC);
