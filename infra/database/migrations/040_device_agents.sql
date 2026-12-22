-- The endpoint agent version each device last reported. It is operational
-- metadata from an HTTP header on the authenticated mesh connection, not
-- signed evidence. A device whose agent predates the header has no row.
CREATE TABLE device_agents (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    version text NOT NULL CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$'),
    -- When the controller first saw this version on this device.
    since timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, device_id),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);
