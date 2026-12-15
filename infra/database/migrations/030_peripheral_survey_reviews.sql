-- #379: administrator campaign settings, optional time a reported problem was
-- first noticed, and administrator review of self-reported peripheral faults.
-- Reviews record the console session identity, never the endpoint user.
ALTER TABLE peripheral_survey_cycles
    ADD COLUMN quiet_from smallint CHECK (quiet_from BETWEEN 0 AND 23),
    ADD COLUMN quiet_until smallint CHECK (quiet_until BETWEEN 0 AND 23),
    ADD COLUMN defer_hours smallint NOT NULL DEFAULT 12 CHECK (defer_hours BETWEEN 1 AND 72),
    ADD COLUMN cooldown_days smallint NOT NULL DEFAULT 0 CHECK (cooldown_days BETWEEN 0 AND 90),
    ADD CONSTRAINT peripheral_survey_quiet_pair CHECK ((quiet_from IS NULL) = (quiet_until IS NULL));
ALTER TABLE peripheral_survey_responses
    ADD COLUMN monitor_observed text CHECK (monitor_observed IN ('today','past_week','longer')),
    ADD COLUMN keyboard_observed text CHECK (keyboard_observed IN ('today','past_week','longer')),
    ADD COLUMN mouse_observed text CHECK (mouse_observed IN ('today','past_week','longer')),
    ADD CONSTRAINT peripheral_survey_observed_problem CHECK (
        (monitor_observed IS NULL OR monitor IN ('intermittent','not_working')) AND
        (keyboard_observed IS NULL OR keyboard IN ('intermittent','not_working')) AND
        (mouse_observed IS NULL OR mouse IN ('intermittent','not_working')));
CREATE TABLE peripheral_survey_reviews (
    deployment_id text NOT NULL,
    survey_id text NOT NULL,
    device_id text NOT NULL,
    peripheral text NOT NULL CHECK (peripheral IN ('monitor','keyboard','mouse')),
    decision text NOT NULL CHECK (decision IN ('repair','replace','no_fault_found')),
    reviewed_at timestamptz NOT NULL,
    reviewer_issuer text NOT NULL,
    reviewer_subject text NOT NULL,
    PRIMARY KEY (deployment_id, survey_id, device_id, peripheral),
    FOREIGN KEY (deployment_id, survey_id, device_id)
        REFERENCES peripheral_survey_responses(deployment_id, survey_id, device_id)
);
