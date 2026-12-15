-- The Onboarding checklist asks whether any real endpoint has reported.
-- Recording the first endpoint-sourced report at ingest keeps that check from
-- parsing every device's latest payload, which fixture fleets make slow.
ALTER TABLE device_enrollments ADD COLUMN first_endpoint_report_at timestamptz;

-- Read each device's newest evidence row. Probe results, federated updates and
-- key rotations also advance last_sequence without writing evidence.
UPDATE device_enrollments d SET first_endpoint_report_at = latest.received_at
FROM (
    SELECT DISTINCT ON (deployment_id, device_id) deployment_id, device_id, received_at, payload_bytes
    FROM device_evidence
    ORDER BY deployment_id, device_id, sequence DESC
) latest
WHERE latest.deployment_id = d.deployment_id AND latest.device_id = d.device_id
    AND convert_from(latest.payload_bytes, 'UTF8')::json->>'source' = 'endpoint';

CREATE INDEX device_enrollments_endpoint_reported
    ON device_enrollments (deployment_id) WHERE first_endpoint_report_at IS NOT NULL;
