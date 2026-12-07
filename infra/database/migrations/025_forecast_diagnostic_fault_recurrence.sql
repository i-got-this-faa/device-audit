-- #357: allow 'fault_recurrence' forecast diagnostic triggers so recurrent
-- classified faults can schedule the bounded read-only system_errors.v1 probe.

ALTER TABLE forecast_diagnostic_triggers
    DROP CONSTRAINT forecast_diagnostic_triggers_category_check,
    ADD CONSTRAINT forecast_diagnostic_triggers_category_check
        CHECK (category IN ('cpu', 'gpu', 'memory', 'storage', 'battery', 'thermal', 'network', 'fault_recurrence'));
