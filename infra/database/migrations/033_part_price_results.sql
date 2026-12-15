-- Public part-price lookups survive restarts so the console can show market
-- estimates for the fleet's parts without asking the provider again. Rows
-- hold only public listing data: maker, part number, market and listings.
CREATE TABLE part_price_results (
    deployment_id text NOT NULL REFERENCES controller_deployments(deployment_id),
    manufacturer text NOT NULL CHECK (manufacturer ~ '^[A-Z0-9][A-Z0-9 .&()-]{1,63}$'),
    part_number text NOT NULL CHECK (part_number ~ '^[A-Z0-9][A-Z0-9._/-]{2,63}$'),
    market text NOT NULL CHECK (market IN ('IN', 'US', 'GB', 'DE')),
    checked_at timestamptz NOT NULL,
    result jsonb NOT NULL CHECK (jsonb_typeof(result) = 'object'),
    PRIMARY KEY (deployment_id, manufacturer, part_number, market)
);
