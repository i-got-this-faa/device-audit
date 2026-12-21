-- A device name is the memorable label people use for a device, such as
-- lab-a-014. The device ID stays bound to the signing key; only the name
-- changes. Names are unique within a deployment. A device enrolled before
-- this migration, or with an administrator-issued token, has no row until an
-- administrator names it.
CREATE TABLE device_names (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    name text NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'),
    -- Retain automatic numbers across renames. Custom IDs never advance the counter.
    numbered_prefix text,
    assigned_number bigint CHECK (assigned_number > 0),
    CHECK ((numbered_prefix IS NULL) = (assigned_number IS NULL)),
    UNIQUE (deployment_id, numbered_prefix, assigned_number),
    set_by_issuer text NOT NULL,
    set_by_subject text NOT NULL,
    set_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, device_id),
    UNIQUE (deployment_id, name),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);

-- The name an installer reservation asked for. NULL lets the controller
-- number the device at admission.
ALTER TABLE bootstrap_tokens
    ADD COLUMN requested_device_name text CHECK (requested_device_name ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'),
    ADD CHECK (requested_device_name IS NULL OR installer_signing_key_id IS NOT NULL);

CREATE INDEX bootstrap_tokens_requested_name ON bootstrap_tokens (deployment_id, requested_device_name)
    WHERE requested_device_name IS NOT NULL AND NOT superseded AND consumed_at IS NULL;
