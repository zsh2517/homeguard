-- Export the request log first if its history needs to survive a downgrade.
DROP TABLE access_logs;
ALTER TABLE audit_events DROP COLUMN session_ref;
ALTER TABLE sites DROP COLUMN request_log_mode;
