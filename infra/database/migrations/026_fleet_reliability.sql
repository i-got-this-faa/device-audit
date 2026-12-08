-- The watermark is the first incomplete UTC day. The device cursor allows
-- backfill to commit in small batches even on a busy day.
CREATE TABLE fleet_reliability_progress (
    deployment_id text PRIMARY KEY REFERENCES controller_deployments(deployment_id),
    next_day date NOT NULL,
    last_device_id text NOT NULL DEFAULT ''
);

CREATE TABLE fleet_reliability_days (
    deployment_id text NOT NULL,
    day date NOT NULL,
    device_id text NOT NULL,
    telemetry_observed boolean NOT NULL,
    device_findings jsonb NOT NULL CHECK (jsonb_typeof(device_findings) = 'object'),
    component_findings jsonb NOT NULL CHECK (jsonb_typeof(component_findings) = 'object'),
    PRIMARY KEY (deployment_id, day, device_id)
);

-- queued_at orders repairs first in, first out, so a key that keeps being
-- re-dirtied waits behind older keys. A failed rebuild sets retry_after: the
-- key stays dirty, which keeps affected windows pending, but the worker skips
-- it until then. Re-dirtying an existing key keeps both values.
CREATE TABLE fleet_reliability_dirty_days (
    deployment_id text NOT NULL,
    day date NOT NULL,
    device_id text NOT NULL,
    queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    retry_after timestamptz,
    PRIMARY KEY (deployment_id, day, device_id)
);
CREATE INDEX fleet_reliability_dirty_queue_idx
    ON fleet_reliability_dirty_days (deployment_id, queued_at, day, device_id);

CREATE INDEX fleet_reliability_inventory_idx
    ON inventory_revisions (deployment_id, device_id, observed_at DESC, revision DESC);
CREATE INDEX fleet_reliability_evidence_device_idx
    ON device_evidence (deployment_id, device_id, collected_at, sequence);
CREATE INDEX fleet_reliability_evidence_day_idx
    ON device_evidence (deployment_id, collected_at, device_id);
CREATE INDEX fleet_reliability_prediction_day_idx
    ON device_predictions (deployment_id, as_of, device_id);
CREATE INDEX fleet_reliability_diagnostic_day_idx
    ON diagnostic_results (deployment_id, finished_at, device_id);
CREATE INDEX fleet_reliability_diagnostic_device_idx
    ON diagnostic_results (deployment_id, device_id, finished_at);

-- Invalidation commits with the source transaction. Updating an existing key
-- is intentional: a writer must acquire the key lock even when already dirty,
-- so it cannot publish a change behind a worker deleting that key.
CREATE FUNCTION fleet_reliability_invalidate(scope text, device text, event_day date, lookahead integer)
RETURNS void LANGUAGE sql AS $$
    INSERT INTO fleet_reliability_dirty_days (deployment_id, day, device_id)
    SELECT scope, event_day + offset_days, device
    FROM generate_series(0, lookahead) AS offset_days
    ON CONFLICT (deployment_id, day, device_id)
    DO UPDATE SET device_id = EXCLUDED.device_id
$$;

CREATE FUNCTION fleet_reliability_input_changed() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    event_at timestamptz;
    scope text;
    device text;
    lookahead integer := 0;
BEGIN
    IF TG_OP = 'DELETE' THEN
        scope := OLD.deployment_id;
        device := OLD.device_id;
    ELSE
        scope := NEW.deployment_id;
        device := NEW.device_id;
    END IF;
    CASE TG_TABLE_NAME
        WHEN 'device_evidence' THEN
            -- FaultHistory reads a trailing 28-day window.
            lookahead := 27;
            IF TG_OP = 'DELETE' THEN
                event_at := OLD.collected_at;
            ELSE
                event_at := NEW.collected_at;
            END IF;
        WHEN 'device_predictions' THEN
            event_at := NEW.as_of;
        WHEN 'diagnostic_results' THEN
            event_at := NEW.finished_at;
        WHEN 'forecast_diagnostic_triggers' THEN
            SELECT finished_at INTO event_at FROM diagnostic_results
            WHERE deployment_id = scope AND device_id = device AND assignment_id = NEW.assignment_id;
        WHEN 'audit_evidence' THEN
            IF TG_OP = 'DELETE' THEN
                SELECT finished_at INTO event_at FROM diagnostic_results
                WHERE deployment_id = scope AND device_id = device AND assignment_id = substr(OLD.source_ref, 12);
            ELSE
                SELECT finished_at INTO event_at FROM diagnostic_results
                WHERE deployment_id = scope AND device_id = device AND assignment_id = substr(NEW.source_ref, 12);
            END IF;
    END CASE;
    IF event_at IS NOT NULL THEN
        PERFORM fleet_reliability_invalidate(scope, device, (event_at AT TIME ZONE 'UTC')::date, lookahead);
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER fleet_reliability_evidence_changed AFTER INSERT OR DELETE ON device_evidence
    FOR EACH ROW EXECUTE FUNCTION fleet_reliability_input_changed();
CREATE TRIGGER fleet_reliability_prediction_changed AFTER INSERT ON device_predictions
    FOR EACH ROW EXECUTE FUNCTION fleet_reliability_input_changed();
CREATE TRIGGER fleet_reliability_diagnostic_changed AFTER INSERT ON diagnostic_results
    FOR EACH ROW EXECUTE FUNCTION fleet_reliability_input_changed();
CREATE TRIGGER fleet_reliability_trigger_changed AFTER INSERT ON forecast_diagnostic_triggers
    FOR EACH ROW EXECUTE FUNCTION fleet_reliability_input_changed();
CREATE TRIGGER fleet_reliability_audit_added AFTER INSERT ON audit_evidence
    FOR EACH ROW WHEN (NEW.kind = 'diagnostic') EXECUTE FUNCTION fleet_reliability_input_changed();
CREATE TRIGGER fleet_reliability_audit_removed AFTER DELETE ON audit_evidence
    FOR EACH ROW WHEN (OLD.kind = 'diagnostic') EXECUTE FUNCTION fleet_reliability_input_changed();
