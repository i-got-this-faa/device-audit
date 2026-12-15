-- Only pre-upgrade enrollments that sent a real endpoint report need a pass;
-- fixture-only histories would otherwise hold controller startup for minutes.
-- The cursor is the highest sequence still to inspect. NULL means the device
-- is up to date.
ALTER TABLE device_enrollments ADD COLUMN inventory_backfill_through bigint;
UPDATE device_enrollments SET inventory_backfill_through = last_sequence
    WHERE first_endpoint_report_at IS NOT NULL;
CREATE INDEX pending_endpoint_inventory ON device_enrollments (deployment_id, device_id)
    WHERE inventory_backfill_through IS NOT NULL;

-- A pre-upgrade correction can postdate the last evidence. Remember that
-- observation for comparison without making it the current revision.
ALTER TABLE device_enrollments ADD COLUMN corrected_endpoint_components jsonb;
CREATE INDEX endpoint_inventory_history ON inventory_revisions (deployment_id, device_id, revision DESC)
    WHERE actor_issuer = 'device-audit:endpoint';
