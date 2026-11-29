-- SEC10 #132: retention enforcement for raw audit evidence with explicit
-- tombstones. Once retention_expires_at has passed, the raw bytes in
-- audit_evidence may be deleted, but only in the same transaction that records
-- an immutable tombstone. The tombstone keeps the metadata a signed manifest
-- reference already carries (kind, schema, device, recorded SHA-256, size and
-- times) and records when and why the bytes were purged. It holds no content,
-- source reference or actor, and it never proves what the deleted bytes were.

CREATE TABLE audit_evidence_tombstones (
    deployment_id text NOT NULL,
    evidence_id text NOT NULL CHECK (evidence_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    kind text NOT NULL CHECK (kind IN ('telemetry', 'prediction', 'diagnostic')),
    schema_version text NOT NULL CHECK (length(schema_version) BETWEEN 1 AND 128),
    device_id text NOT NULL,
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    size_bytes integer NOT NULL CHECK (size_bytes BETWEEN 1 AND 10485760),
    stored_at timestamptz NOT NULL,
    retention_expires_at timestamptz NOT NULL,
    purged_at timestamptz NOT NULL,
    reason text NOT NULL CHECK (reason = 'retention_ended'),
    schedule_version text NOT NULL CHECK (length(schedule_version) BETWEEN 1 AND 128),
    PRIMARY KEY (deployment_id, evidence_id),
    CHECK (retention_expires_at > stored_at),
    -- Bytes are never purged before their retention ended.
    CHECK (purged_at >= retention_expires_at)
);

CREATE FUNCTION audit_evidence_tombstones_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_evidence_tombstones rows are immutable' USING ERRCODE = 'integrity_constraint_violation';
END
$$;
CREATE TRIGGER audit_evidence_tombstones_immutable BEFORE UPDATE OR DELETE ON audit_evidence_tombstones
    FOR EACH ROW EXECUTE FUNCTION audit_evidence_tombstones_immutable();

-- A manifest reference now outlives its raw evidence, so it can no longer be a
-- foreign key to audit_evidence. A new reference must still name a stored
-- record at the time the manifest is written.
ALTER TABLE audit_manifest_evidence
    DROP CONSTRAINT audit_manifest_evidence_deployment_id_reference_id_fkey;

CREATE FUNCTION audit_manifest_evidence_reference_exists() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM audit_evidence
                   WHERE deployment_id = NEW.deployment_id AND evidence_id = NEW.reference_id) THEN
        RAISE EXCEPTION 'manifest reference % names no stored audit evidence', NEW.reference_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER audit_manifest_evidence_reference_exists BEFORE INSERT ON audit_manifest_evidence
    FOR EACH ROW EXECUTE FUNCTION audit_manifest_evidence_reference_exists();

-- Rows stay immutable. A delete is the one allowed change, and only for a row
-- whose exact tombstone is already recorded with the purge at or after the end
-- of its retention.
CREATE OR REPLACE FUNCTION audit_evidence_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND EXISTS (
        SELECT 1 FROM audit_evidence_tombstones t
        WHERE t.deployment_id = OLD.deployment_id AND t.evidence_id = OLD.evidence_id
          AND t.kind = OLD.kind AND t.schema_version = OLD.schema_version
          AND t.device_id = OLD.device_id AND t.sha256 = OLD.sha256
          AND t.size_bytes = octet_length(OLD.content)
          AND t.stored_at = OLD.stored_at AND t.retention_expires_at = OLD.retention_expires_at
          AND t.purged_at >= OLD.retention_expires_at) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_evidence rows are immutable until retention ends and a tombstone is recorded'
        USING ERRCODE = 'integrity_constraint_violation';
END
$$;

-- An evidence ID that was purged is never reused for other bytes.
CREATE FUNCTION audit_evidence_not_tombstoned() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM audit_evidence_tombstones
               WHERE deployment_id = NEW.deployment_id AND evidence_id = NEW.evidence_id) THEN
        RAISE EXCEPTION 'evidence ID % was purged and cannot be reused', NEW.evidence_id
            USING ERRCODE = 'unique_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER audit_evidence_not_tombstoned BEFORE INSERT ON audit_evidence
    FOR EACH ROW EXECUTE FUNCTION audit_evidence_not_tombstoned();
