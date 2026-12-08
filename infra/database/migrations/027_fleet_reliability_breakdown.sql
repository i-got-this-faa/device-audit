-- #358: daily rollups keep the wear gauge readings that replacement
-- projections fit, and device findings now name the condition signal behind
-- each issue. Existing rows lack both, so the rollup is rebuilt: clearing
-- progress makes the worker restart at the first enrollment day, and reports
-- stay pending until the rebuilt days reach the requested window.
ALTER TABLE fleet_reliability_days
    ADD COLUMN wear_readings jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(wear_readings) = 'object');

DELETE FROM fleet_reliability_dirty_days;
DELETE FROM fleet_reliability_days;
DELETE FROM fleet_reliability_progress;
