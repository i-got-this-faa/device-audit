-- SEC11 #133: auditable device retirement, removal and signing-key history.
--
-- device_key_history keeps one row per signing key a device was ever enrolled
-- with. A row is opened by the enrollment insert and may be ended once, by
-- revocation, retirement or removal; after that it is frozen and never deleted,
-- so a key (and the device ID) is not reusable. device_lifecycle_events is an
-- append-only audit record of the retire and remove operations, at most one of
-- each per device. device_evidence_cleanup records when a removed device's audit
-- evidence will have been purged under the SEC10 retention schedule.
-- Admission stays device_enrollments.revoked_at.

CREATE TABLE device_key_history (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    signing_key_id text NOT NULL CHECK (signing_key_id ~ '^ed25519:[a-f0-9]{64}$'),
    valid_from timestamptz NOT NULL,
    ended_at timestamptz,
    end_reason text CHECK (end_reason IN ('revoked', 'retired', 'removed')),
    actor_issuer text CHECK (actor_issuer IS NULL OR length(actor_issuer) BETWEEN 1 AND 2048),
    actor_subject text CHECK (actor_subject IS NULL OR length(actor_subject) BETWEEN 1 AND 255),
    PRIMARY KEY (deployment_id, device_id, signing_key_id),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id),
    CHECK ((ended_at IS NULL) = (end_reason IS NULL)),
    CHECK (ended_at IS NULL OR ended_at >= valid_from)
);

INSERT INTO device_key_history (deployment_id, device_id, signing_key_id, valid_from, ended_at, end_reason, actor_issuer, actor_subject)
SELECT d.deployment_id, d.device_id, d.signing_key_id, d.enrolled_at, d.revoked_at,
       CASE WHEN d.revoked_at IS NULL THEN NULL ELSE 'revoked' END, r.actor_issuer, r.actor_subject
FROM device_enrollments d
LEFT JOIN device_revocation_events r ON r.deployment_id = d.deployment_id AND r.device_id = d.device_id;

CREATE FUNCTION device_key_history_open() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO device_key_history (deployment_id, device_id, signing_key_id, valid_from)
    VALUES (NEW.deployment_id, NEW.device_id, NEW.signing_key_id, NEW.enrolled_at);
    RETURN NEW;
END
$$;
CREATE TRIGGER device_key_history_open AFTER INSERT ON device_enrollments
    FOR EACH ROW EXECUTE FUNCTION device_key_history_open();

-- A key's history may only be ended, once. Nothing else changes and nothing is deleted.
CREATE FUNCTION device_key_history_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL
       AND NEW.deployment_id = OLD.deployment_id AND NEW.device_id = OLD.device_id
       AND NEW.signing_key_id = OLD.signing_key_id AND NEW.valid_from = OLD.valid_from THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'device_key_history rows can only be ended once and never deleted'
        USING ERRCODE = 'integrity_constraint_violation';
END
$$;
CREATE TRIGGER device_key_history_guard BEFORE UPDATE OR DELETE ON device_key_history
    FOR EACH ROW EXECUTE FUNCTION device_key_history_guard();

CREATE TABLE device_lifecycle_events (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    action text NOT NULL CHECK (action IN ('retire', 'remove')),
    occurred_at timestamptz NOT NULL,
    reason_reference text NOT NULL CHECK (reason_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    signing_key_id text NOT NULL CHECK (signing_key_id ~ '^ed25519:[a-f0-9]{64}$'),
    actor_issuer text NOT NULL CHECK (length(actor_issuer) BETWEEN 1 AND 2048),
    actor_subject text NOT NULL CHECK (length(actor_subject) BETWEEN 1 AND 255),
    PRIMARY KEY (deployment_id, device_id, action),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);

CREATE FUNCTION device_lifecycle_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% rows are immutable', TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END
$$;
CREATE TRIGGER device_lifecycle_events_immutable BEFORE UPDATE OR DELETE ON device_lifecycle_events
    FOR EACH ROW EXECUTE FUNCTION device_lifecycle_immutable();

-- A removal is only recorded for a device that was retired or revoked, and a
-- retirement only for a device that is not removed.
CREATE FUNCTION device_lifecycle_order() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM device_enrollments
                   WHERE deployment_id = NEW.deployment_id AND device_id = NEW.device_id AND revoked_at IS NOT NULL) THEN
        RAISE EXCEPTION 'device % must be revoked or retired first', NEW.device_id USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.action = 'retire' AND EXISTS (SELECT 1 FROM device_lifecycle_events
                   WHERE deployment_id = NEW.deployment_id AND device_id = NEW.device_id AND action = 'remove') THEN
        RAISE EXCEPTION 'device % is already removed', NEW.device_id USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER device_lifecycle_order BEFORE INSERT ON device_lifecycle_events
    FOR EACH ROW EXECUTE FUNCTION device_lifecycle_order();

CREATE TABLE device_evidence_cleanup (
    deployment_id text NOT NULL,
    device_id text NOT NULL,
    scheduled_at timestamptz NOT NULL,
    -- The latest retention end among the device's audit evidence at scheduling
    -- time, or scheduled_at when it had none. Bytes are never purged earlier.
    complete_after timestamptz NOT NULL,
    completed_at timestamptz,
    PRIMARY KEY (deployment_id, device_id),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id),
    CHECK (complete_after >= scheduled_at),
    CHECK (completed_at IS NULL OR completed_at >= complete_after)
);

CREATE FUNCTION device_evidence_cleanup_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.completed_at IS NULL AND NEW.completed_at IS NOT NULL
       AND NEW.deployment_id = OLD.deployment_id AND NEW.device_id = OLD.device_id
       AND NEW.scheduled_at = OLD.scheduled_at AND NEW.complete_after = OLD.complete_after THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'device_evidence_cleanup rows can only be completed once and never deleted'
        USING ERRCODE = 'integrity_constraint_violation';
END
$$;
CREATE TRIGGER device_evidence_cleanup_guard BEFORE UPDATE OR DELETE ON device_evidence_cleanup
    FOR EACH ROW EXECUTE FUNCTION device_evidence_cleanup_guard();

-- Once admission is withdrawn it is never restored, and a device's signing key
-- and identity never change: revocation, retirement and removal cannot be
-- undone, and a repeated or racing action cannot resurrect a device.
CREATE FUNCTION device_enrollments_no_resurrection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'device % admission was withdrawn and cannot be restored or changed', OLD.device_id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.signing_key_id <> OLD.signing_key_id OR NEW.public_key <> OLD.public_key THEN
        RAISE EXCEPTION 'device % signing key cannot be replaced in place', OLD.device_id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER device_enrollments_no_resurrection BEFORE UPDATE ON device_enrollments
    FOR EACH ROW EXECUTE FUNCTION device_enrollments_no_resurrection();
