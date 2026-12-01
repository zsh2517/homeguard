ALTER TABLE audit_events
    DROP COLUMN request_query,
    DROP COLUMN request_path,
    DROP COLUMN request_method;

ALTER TABLE sites DROP COLUMN access_log_mode;
