CREATE TABLE audit_fingerprint_key (
    singleton boolean PRIMARY KEY CHECK (singleton),
    secret bytea NOT NULL CHECK (octet_length(secret) = 32)
);
INSERT INTO audit_fingerprint_key VALUES (true,
    decode(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 'hex'));
CREATE TABLE audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    kind text NOT NULL,
    result text NOT NULL,
    method text NOT NULL,
    site_id bigint,
    site_domain text NOT NULL,
    username text NOT NULL,
    source_ip inet,
    reason text NOT NULL,
    attempt_tag text,
    password_id bigint,
    CHECK (password_id IS NULL OR
           (site_id IS NOT NULL AND kind='site_password' AND result='success' AND method='password'))
);
CREATE INDEX audit_events_time_idx ON audit_events (occurred_at DESC, id DESC);
CREATE INDEX audit_events_site_idx ON audit_events (site_domain, id DESC);
CREATE INDEX audit_events_user_idx ON audit_events (username, id DESC);
CREATE INDEX audit_events_ip_idx ON audit_events (source_ip, id DESC);
GRANT SELECT ON audit_fingerprint_key TO :"runtime_role";
GRANT SELECT, INSERT ON audit_events TO :"runtime_role";
GRANT USAGE ON SEQUENCE audit_events_id_seq TO :"runtime_role";
