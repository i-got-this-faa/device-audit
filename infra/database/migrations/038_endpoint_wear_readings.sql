-- Daily wear readings now come only from the endpoint's own condition
-- readings, because condition plans project them into part replacements.
-- Device-days that already hold readings are queued for a rebuild, so a
-- fixture sample's reading cannot stay in a trend.
INSERT INTO fleet_reliability_dirty_days (deployment_id, day, device_id)
SELECT deployment_id, day, device_id FROM fleet_reliability_days
WHERE wear_readings <> '{}'::jsonb
ON CONFLICT (deployment_id, day, device_id) DO NOTHING;
