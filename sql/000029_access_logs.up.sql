-- Request logging is independent from the existing authentication audit mode.
-- The constant DEFAULT also sets every pre-existing site to basic.
ALTER TABLE sites ADD COLUMN request_log_mode text NOT NULL DEFAULT 'basic'
    CHECK (request_log_mode IN ('off','basic','detailed'));

-- A domain-separated, non-replayable reference. No foreign key to live sessions:
-- a login remains traceable when that session has expired or been revoked.
ALTER TABLE audit_events ADD COLUMN session_ref text;
CREATE INDEX audit_events_session_ref_idx ON audit_events (session_ref)
    WHERE session_ref IS NOT NULL;

CREATE TABLE access_logs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    site_id bigint NOT NULL,
    site_domain text NOT NULL,
    node_id bigint NOT NULL,
    source_ip inet,
    host text NOT NULL,
    request_method text NOT NULL,
    request_path text NOT NULL,
    request_query text NOT NULL,
    protocol text NOT NULL,
    status_code smallint NOT NULL CHECK (status_code BETWEEN 100 AND 599),
    request_bytes bigint NOT NULL CHECK (request_bytes >= 0),
    response_bytes bigint NOT NULL CHECK (response_bytes >= 0),
    duration_us bigint NOT NULL CHECK (duration_us >= 0),
    auth_method text NOT NULL,
    auth_result text NOT NULL,
    reason text NOT NULL,
    username text NOT NULL,
    password_id bigint,
    password_name text NOT NULL,
    session_ref text,
    user_agent text NOT NULL,
    referer text NOT NULL,
    details jsonb
);
CREATE INDEX access_logs_time_idx ON access_logs(occurred_at);
CREATE INDEX access_logs_site_idx ON access_logs(site_id, id DESC);
CREATE INDEX access_logs_host_idx ON access_logs(site_domain, id DESC);
CREATE INDEX access_logs_session_idx ON access_logs(session_ref, id DESC)
    WHERE session_ref IS NOT NULL;
CREATE INDEX access_logs_ip_idx ON access_logs USING gist (source_ip inet_ops);
GRANT SELECT, INSERT ON access_logs TO :"runtime_role";
GRANT USAGE ON SEQUENCE access_logs_id_seq TO :"runtime_role";
