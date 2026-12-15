-- The Onboarding checklist asks whether any real endpoint has reported.
-- Recording the first endpoint-sourced report at ingest keeps that check from
-- parsing every device's latest payload, which fixture fleets make slow.
ALTER TABLE device_enrollments ADD COLUMN first_endpoint_report_at timestamptz;

UPDATE device_enrollments d SET first_endpoint_report_at = e.received_at
FROM device_evidence e
WHERE e.deployment_id = d.deployment_id AND e.device_id = d.device_id
    AND e.sequence = d.last_sequence
    AND convert_from(e.payload_bytes, 'UTF8')::json->>'source' = 'endpoint';

CREATE INDEX device_enrollments_endpoint_reported
    ON device_enrollments (deployment_id) WHERE first_endpoint_report_at IS NOT NULL;
