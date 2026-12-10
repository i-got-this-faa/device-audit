-- Self-reported peripheral condition is separate from telemetry and signed
-- audit evidence. Eligibility is snapshotted for each deployment/cycle.
CREATE TABLE peripheral_survey_cycles (
    deployment_id text NOT NULL REFERENCES controller_deployments(deployment_id),
    survey_id text NOT NULL CHECK (survey_id ~ '^[a-f0-9]{32}$'),
    opens_at timestamptz NOT NULL,
    closes_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, survey_id),
    CHECK (closes_at > opens_at AND closes_at <= opens_at + interval '30 days')
);
CREATE TABLE peripheral_survey_devices (
    deployment_id text NOT NULL,
    survey_id text NOT NULL,
    device_id text NOT NULL,
    PRIMARY KEY (deployment_id, survey_id, device_id),
    FOREIGN KEY (deployment_id, survey_id) REFERENCES peripheral_survey_cycles(deployment_id, survey_id),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);
CREATE INDEX peripheral_survey_devices_for_endpoint
    ON peripheral_survey_devices (deployment_id, device_id, survey_id);
CREATE TABLE peripheral_survey_responses (
    deployment_id text NOT NULL,
    survey_id text NOT NULL,
    device_id text NOT NULL,
    response_id text NOT NULL CHECK (response_id ~ '^[a-f0-9]{32}$'),
    received_at timestamptz NOT NULL,
    monitor text NOT NULL CHECK (monitor IN ('working','intermittent','not_working','not_present','not_sure')),
    keyboard text NOT NULL CHECK (keyboard IN ('working','intermittent','not_working','not_present','not_sure')),
    mouse text NOT NULL CHECK (mouse IN ('working','intermittent','not_working','not_present','not_sure')),
    PRIMARY KEY (deployment_id, survey_id, device_id),
    FOREIGN KEY (deployment_id, survey_id, device_id)
        REFERENCES peripheral_survey_devices(deployment_id, survey_id, device_id)
);
CREATE INDEX peripheral_survey_responses_latest
    ON peripheral_survey_responses(deployment_id, device_id, received_at DESC, survey_id DESC);
