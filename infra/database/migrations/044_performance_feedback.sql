-- Users rate how their computer performs. Answers name the device, never a
-- person, and hold no free text.
CREATE TABLE feedback_schedules (
    deployment_id text NOT NULL REFERENCES controller_deployments(deployment_id),
    schedule_id text NOT NULL CHECK (schedule_id ~ '^[a-f0-9]{32}$'),
    -- NULL asks once, until closes_at.
    every_days smallint CHECK (every_days BETWEEN 1 AND 90),
    times jsonb NOT NULL CHECK (jsonb_typeof(times) = 'array' AND jsonb_array_length(times) <= 6),
    all_devices boolean NOT NULL,
    created_at timestamptz NOT NULL,
    closes_at timestamptz,
    stopped_at timestamptz,
    created_by_issuer text NOT NULL,
    created_by_subject text NOT NULL,
    PRIMARY KEY (deployment_id, schedule_id),
    CHECK ((every_days IS NULL) = (closes_at IS NOT NULL)),
    CHECK (closes_at > created_at)
);
CREATE TABLE feedback_schedule_devices (
    deployment_id text NOT NULL,
    schedule_id text NOT NULL,
    device_id text NOT NULL,
    PRIMARY KEY (deployment_id, schedule_id, device_id),
    FOREIGN KEY (deployment_id, schedule_id) REFERENCES feedback_schedules(deployment_id, schedule_id),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);
CREATE TABLE feedback_answers (
    deployment_id text NOT NULL,
    schedule_id text NOT NULL,
    round integer NOT NULL CHECK (round >= 0),
    device_id text NOT NULL,
    answer_id text NOT NULL CHECK (answer_id ~ '^[a-f0-9]{32}$'),
    rating smallint NOT NULL CHECK (rating BETWEEN 1 AND 5),
    issue text CHECK (issue IN ('slow_start','slow_apps','freezes','heat_or_noise','network')),
    received_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, schedule_id, round, device_id),
    FOREIGN KEY (deployment_id, schedule_id) REFERENCES feedback_schedules(deployment_id, schedule_id),
    FOREIGN KEY (deployment_id, device_id) REFERENCES device_enrollments(deployment_id, device_id)
);
CREATE INDEX feedback_answers_by_device ON feedback_answers (deployment_id, device_id, received_at DESC);
CREATE INDEX feedback_answers_by_time ON feedback_answers (deployment_id, received_at DESC);
