-- A daily UTC interval, inclusive at the start and exclusive at the end.
ALTER TABLE agent_update_policy ADD COLUMN window_utc text NOT NULL DEFAULT ''
    CHECK (window_utc = '' OR (window_utc ~ '^([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]$'
        AND left(window_utc, 5) <> right(window_utc, 5)));
