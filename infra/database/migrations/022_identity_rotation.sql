-- NET06 #130: independent signing-key and network-key rotation.
--
-- Current admission stays on device_enrollments and device_network_bindings.
-- device_key_history and device_network_key_history keep every key a device was
-- admitted with. A superseded, revoked, retired or removed key stays reserved
-- and cannot be enrolled again. Rotation never clears revoked_at and never
-- moves last_sequence backwards. Nothing here is written on a chain.

ALTER TABLE device_key_history ADD COLUMN public_key bytea;

DROP TRIGGER device_key_history_guard ON device_key_history;

UPDATE device_key_history h
SET public_key = d.public_key
FROM device_enrollments d
WHERE h.deployment_id = d.deployment_id
  AND h.device_id = d.device_id
  AND h.signing_key_id = d.signing_key_id
  AND h.public_key IS NULL;

ALTER TABLE device_key_history ALTER COLUMN public_key SET NOT NULL;
ALTER TABLE device_key_history ADD CONSTRAINT device_key_history_public_key_len CHECK (octet_length(public_key) = 32);

DO $$
DECLARE cname text;
BEGIN
    SELECT conname INTO cname FROM pg_constraint
    WHERE conrelid = 'device_key_history'::regclass AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%revoked%'
      AND pg_get_constraintdef(oid) NOT LIKE '%ended_at%';
    IF cname IS NULL THEN
        RAISE EXCEPTION 'device_key_history end_reason check not found';
    END IF;
    EXECUTE format('ALTER TABLE device_key_history DROP CONSTRAINT %I', cname);
END $$;

ALTER TABLE device_key_history ADD CONSTRAINT device_key_history_end_reason_check
    CHECK (end_reason IS NULL OR end_reason IN ('revoked', 'retired', 'removed', 'superseded'));

CREATE UNIQUE INDEX device_key_history_signing_key ON device_key_history (deployment_id, signing_key_id);

CREATE OR REPLACE FUNCTION device_key_history_open() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO device_key_history (deployment_id, device_id, signing_key_id, public_key, valid_from)
    VALUES (NEW.deployment_id, NEW.device_id, NEW.signing_key_id, NEW.public_key, NEW.enrolled_at);
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION device_key_history_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL
       AND NEW.deployment_id = OLD.deployment_id AND NEW.device_id = OLD.device_id
       AND NEW.signing_key_id = OLD.signing_key_id AND NEW.valid_from = OLD.valid_from
       AND NEW.public_key = OLD.public_key THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'device_key_history rows can only be ended once and never deleted'
        USING ERRCODE = 'integrity_constraint_violation';
END
$$;

CREATE TRIGGER device_key_history_guard BEFORE UPDATE OR DELETE ON device_key_history
    FOR EACH ROW EXECUTE FUNCTION device_key_history_guard();

CREATE TABLE device_network_key_history (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    network_public_key bytea NOT NULL CHECK (octet_length(network_public_key) = 32),
    valid_from timestamptz NOT NULL,
    ended_at timestamptz,
    end_reason text CHECK (end_reason IS NULL OR end_reason IN ('superseded', 'revoked', 'retired', 'removed')),
    PRIMARY KEY (deployment_id, network_public_key),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id),
    CHECK ((ended_at IS NULL) = (end_reason IS NULL)),
    CHECK (ended_at IS NULL OR ended_at >= valid_from)
);

CREATE INDEX device_network_key_history_device ON device_network_key_history (deployment_id, device_id);

INSERT INTO device_network_key_history (deployment_id, device_id, network_public_key, valid_from, ended_at, end_reason)
SELECT n.deployment_id, n.device_id, n.network_public_key, d.enrolled_at, d.revoked_at,
       CASE WHEN d.revoked_at IS NULL THEN NULL ELSE 'revoked' END
FROM device_network_bindings n
JOIN device_enrollments d USING (deployment_id, device_id);

CREATE FUNCTION device_network_key_history_open() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE enrolled timestamptz;
BEGIN
    SELECT enrolled_at INTO enrolled FROM device_enrollments
    WHERE deployment_id = NEW.deployment_id AND device_id = NEW.device_id;
    IF enrolled IS NULL THEN
        RAISE EXCEPTION 'network binding without an enrollment' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    INSERT INTO device_network_key_history (deployment_id, device_id, network_public_key, valid_from)
    VALUES (NEW.deployment_id, NEW.device_id, NEW.network_public_key, enrolled);
    RETURN NEW;
END
$$;

CREATE TRIGGER device_network_key_history_open AFTER INSERT ON device_network_bindings
    FOR EACH ROW EXECUTE FUNCTION device_network_key_history_open();

CREATE FUNCTION device_network_key_history_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL
       AND NEW.deployment_id = OLD.deployment_id AND NEW.device_id = OLD.device_id
       AND NEW.network_public_key = OLD.network_public_key AND NEW.valid_from = OLD.valid_from THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'device_network_key_history rows can only be ended once and never deleted'
        USING ERRCODE = 'integrity_constraint_violation';
END
$$;

CREATE TRIGGER device_network_key_history_guard BEFORE UPDATE OR DELETE ON device_network_key_history
    FOR EACH ROW EXECUTE FUNCTION device_network_key_history_guard();

-- Signing-key replacement is allowed only inside a rotation transaction, and
-- never after admission was withdrawn. last_sequence may still advance.
CREATE OR REPLACE FUNCTION device_enrollments_no_resurrection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'device % admission was withdrawn and cannot be restored or changed', OLD.device_id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.signing_key_id <> OLD.signing_key_id OR NEW.public_key <> OLD.public_key THEN
        IF current_setting('device_audit.signing_rotation', true) IS DISTINCT FROM 'admit'
           OR OLD.revoked_at IS NOT NULL
           OR NEW.revoked_at IS NOT NULL
           OR NEW.deployment_id <> OLD.deployment_id
           OR NEW.device_id <> OLD.device_id
           OR NEW.challenge_id <> OLD.challenge_id
           OR NEW.enrolled_at <> OLD.enrolled_at
           OR NEW.envelope <> OLD.envelope
           OR NEW.request_sha256 <> OLD.request_sha256 THEN
            RAISE EXCEPTION 'device % signing key cannot be replaced in place', OLD.device_id
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION device_network_bindings_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'network bindings cannot be deleted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.deployment_id <> OLD.deployment_id OR NEW.device_id <> OLD.device_id THEN
        RAISE EXCEPTION 'network binding identity cannot change' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.network_public_key IS DISTINCT FROM OLD.network_public_key
       OR NEW.request_sha256 IS DISTINCT FROM OLD.request_sha256 THEN
        IF current_setting('device_audit.network_rotation', true) IS DISTINCT FROM 'admit' THEN
            RAISE EXCEPTION 'network identity cannot be replaced in place' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER device_network_bindings_guard BEFORE UPDATE OR DELETE ON device_network_bindings
    FOR EACH ROW EXECUTE FUNCTION device_network_bindings_guard();

CREATE TABLE device_identity_rotations (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    sequence bigint NOT NULL CHECK (sequence BETWEEN 2 AND 9007199254740991),
    kind text NOT NULL CHECK (kind IN ('signing', 'network')),
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    signing_key_id text NOT NULL CHECK (signing_key_id ~ '^ed25519:[a-f0-9]{64}$'),
    previous_signing_key_id text NOT NULL CHECK (previous_signing_key_id ~ '^ed25519:[a-f0-9]{64}$'),
    network_public_key bytea NOT NULL CHECK (octet_length(network_public_key) = 32),
    previous_network_public_key bytea NOT NULL CHECK (octet_length(previous_network_public_key) = 32),
    rotated_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, device_id, sequence),
    UNIQUE (deployment_id, device_id, request_sha256),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);

CREATE TRIGGER device_identity_rotations_immutable BEFORE UPDATE OR DELETE ON device_identity_rotations
    FOR EACH ROW EXECUTE FUNCTION device_lifecycle_immutable();

CREATE TABLE network_rotation_challenges (
    deployment_id text NOT NULL,
    challenge_id text NOT NULL CHECK (challenge_id ~ '^[a-f0-9]{64}$'),
    device_id text NOT NULL,
    sequence bigint NOT NULL CHECK (sequence BETWEEN 2 AND 9007199254740991),
    signing_key_id text NOT NULL CHECK (signing_key_id ~ '^ed25519:[a-f0-9]{64}$'),
    previous_network_public_key bytea NOT NULL CHECK (octet_length(previous_network_public_key) = 32),
    new_network_public_key bytea NOT NULL CHECK (octet_length(new_network_public_key) = 32),
    proof_sha256 bytea NOT NULL CHECK (octet_length(proof_sha256) = 32),
    sealed_proof bytea NOT NULL CHECK (octet_length(sealed_proof) = 80),
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (deployment_id, challenge_id),
    UNIQUE (deployment_id, device_id, sequence),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '10 minutes'),
    CHECK (consumed_at IS NULL OR (consumed_at >= created_at AND consumed_at < expires_at))
);

CREATE FUNCTION network_rotation_challenges_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.consumed_at IS NULL AND NEW.consumed_at IS NOT NULL
       AND NEW.deployment_id = OLD.deployment_id AND NEW.challenge_id = OLD.challenge_id
       AND NEW.device_id = OLD.device_id AND NEW.sequence = OLD.sequence
       AND NEW.signing_key_id = OLD.signing_key_id
       AND NEW.previous_network_public_key = OLD.previous_network_public_key
       AND NEW.new_network_public_key = OLD.new_network_public_key
       AND NEW.proof_sha256 = OLD.proof_sha256 AND NEW.sealed_proof = OLD.sealed_proof
       AND NEW.request_sha256 = OLD.request_sha256
       AND NEW.created_at = OLD.created_at AND NEW.expires_at = OLD.expires_at THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'network rotation challenges can only be consumed once and never deleted'
        USING ERRCODE = 'integrity_constraint_violation';
END
$$;

CREATE TRIGGER network_rotation_challenges_guard BEFORE UPDATE OR DELETE ON network_rotation_challenges
    FOR EACH ROW EXECUTE FUNCTION network_rotation_challenges_guard();
