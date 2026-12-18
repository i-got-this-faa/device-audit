CREATE TABLE part_price_budget (
    deployment_id text NOT NULL REFERENCES controller_deployments(deployment_id),
    utc_day date NOT NULL,
    attempts integer NOT NULL CHECK (attempts BETWEEN 1 AND 200),
    PRIMARY KEY (deployment_id, utc_day)
);
