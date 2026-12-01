ALTER TABLE sites
    ADD COLUMN access_log_mode text NOT NULL DEFAULT 'off'
    CHECK (access_log_mode IN ('off', 'brief', 'detailed'));

ALTER TABLE audit_events
    ADD COLUMN request_method text NOT NULL DEFAULT '',
    ADD COLUMN request_path text NOT NULL DEFAULT '',
    ADD COLUMN request_query text NOT NULL DEFAULT '';
