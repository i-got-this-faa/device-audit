-- Persist nullable deterministic health status/reason and structured
-- signal-coverage.v1 provenance on device_predictions records. Legacy rows
-- created before this migration keep NULL in all three columns.

ALTER TABLE device_predictions
    ADD COLUMN deterministic_status text
        CHECK (deterministic_status IS NULL OR deterministic_status IN ('unknown', 'healthy', 'degraded', 'critical')),
    ADD COLUMN deterministic_reason text
        CHECK (deterministic_reason IS NULL OR length(deterministic_reason) BETWEEN 1 AND 128),
    ADD COLUMN signal_coverage jsonb
        CHECK (signal_coverage IS NULL OR jsonb_typeof(signal_coverage) = 'object'),
    ADD CONSTRAINT device_predictions_deterministic_pair_check
        CHECK ((deterministic_status IS NULL) = (deterministic_reason IS NULL));
