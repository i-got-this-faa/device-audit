-- WP30: durable fleet and operational alerts plus an append-only notification
-- event log whose IDs are assigned under a per-deployment row lock so
-- concurrent transactions always commit in strict ID order and a cursor poller
-- can never skip a late commit or be stalled by unrelated database traffic.

CREATE TABLE alerts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    deployment_id text NOT NULL REFERENCES controller_deployments(deployment_id),
    kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]{0,63}$'),
    severity text NOT NULL CHECK (severity IN ('warning', 'critical')),
    device_id text CHECK (device_id IS NULL OR device_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    component text CHECK (component IS NULL OR (length(component) BETWEEN 1 AND 128)),
    summary text NOT NULL DEFAULT '' CHECK (length(summary) <= 512),
    opened_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    clear_streak integer NOT NULL DEFAULT 0 CHECK (clear_streak >= 0),
    acknowledged_by_issuer text CHECK (acknowledged_by_issuer IS NULL OR length(acknowledged_by_issuer) BETWEEN 1 AND 2048),
    acknowledged_by_subject text CHECK (acknowledged_by_subject IS NULL OR length(acknowledged_by_subject) BETWEEN 1 AND 255),
    acknowledged_at timestamptz,
    resolved_at timestamptz,
    CHECK (last_seen_at >= opened_at),
    CHECK ((acknowledged_at IS NULL) = (acknowledged_by_issuer IS NULL) AND (acknowledged_at IS NULL) = (acknowledged_by_subject IS NULL)),
    CHECK (acknowledged_at IS NULL OR acknowledged_at >= opened_at),
    CHECK (resolved_at IS NULL OR resolved_at >= opened_at),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);

-- At most one open alert per (deployment_id, kind, device_id, component).
-- COALESCE handles nullable device_id and component safely; the CHECK
-- constraints above prevent empty strings from colliding with NULL.
CREATE UNIQUE INDEX alerts_open_unique_idx
    ON alerts (deployment_id, kind, COALESCE(device_id, ''), COALESCE(component, ''))
    WHERE resolved_at IS NULL;

CREATE INDEX alerts_deployment_id_desc_idx
    ON alerts (deployment_id, id DESC);

CREATE INDEX alerts_deployment_open_idx
    ON alerts (deployment_id, kind, severity, id DESC)
    WHERE resolved_at IS NULL;

CREATE INDEX alerts_deployment_device_idx
    ON alerts (deployment_id, device_id, id DESC)
    WHERE device_id IS NOT NULL;

-- Serializes alert_events ID assignment per deployment until transaction commit
-- so event IDs are strictly monotonic in commit order without cluster-wide stalls.
CREATE TABLE alert_event_sequences (
    deployment_id text PRIMARY KEY REFERENCES controller_deployments(deployment_id),
    last_event_id bigint NOT NULL DEFAULT 0 CHECK (last_event_id >= 0)
);

-- Append-only alert lifecycle events for GET /v1/notifications.
-- User identities (acknowledged_by_*), hardware serials and raw evidence
-- contents are intentionally absent from this table.
CREATE TABLE alert_events (
    deployment_id text NOT NULL REFERENCES controller_deployments(deployment_id),
    id bigint NOT NULL CHECK (id > 0),
    alert_id bigint NOT NULL REFERENCES alerts(id),
    event_type text NOT NULL CHECK (event_type IN ('opened', 'acknowledged', 'resolved')),
    kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]{0,63}$'),
    severity text NOT NULL CHECK (severity IN ('warning', 'critical')),
    device_id text CHECK (device_id IS NULL OR device_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    component text CHECK (component IS NULL OR (length(component) BETWEEN 1 AND 128)),
    summary text NOT NULL DEFAULT '' CHECK (length(summary) <= 512),
    opened_at timestamptz NOT NULL,
    acknowledged_at timestamptz,
    resolved_at timestamptz,
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, id),
    CHECK (acknowledged_at IS NULL OR acknowledged_at >= opened_at),
    CHECK (resolved_at IS NULL OR resolved_at >= opened_at),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);

CREATE FUNCTION alert_events_assign_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO alert_event_sequences (deployment_id, last_event_id)
    VALUES (NEW.deployment_id, 1)
    ON CONFLICT (deployment_id) DO UPDATE
        SET last_event_id = alert_event_sequences.last_event_id + 1
    RETURNING last_event_id INTO NEW.id;
    RETURN NEW;
END
$$;

CREATE TRIGGER alert_events_before_insert BEFORE INSERT ON alert_events
    FOR EACH ROW EXECUTE FUNCTION alert_events_assign_id();

CREATE FUNCTION alert_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'alert_events rows are immutable' USING ERRCODE = 'integrity_constraint_violation';
END
$$;

CREATE TRIGGER alert_events_no_mutate BEFORE UPDATE OR DELETE ON alert_events
    FOR EACH ROW EXECUTE FUNCTION alert_events_immutable();
