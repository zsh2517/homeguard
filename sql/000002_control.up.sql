CREATE TABLE users (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username text NOT NULL UNIQUE CHECK (length(username) BETWEEN 1 AND 64),
    password_hash text NOT NULL,
    role text NOT NULL CHECK (role IN ('admin', 'user')),
    enabled boolean NOT NULL
);

CREATE TABLE control_sessions (
    id text PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES users ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX control_sessions_user_idx ON control_sessions (user_id);
CREATE INDEX control_sessions_expiry_idx ON control_sessions (expires_at);

CREATE TABLE sites (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL,
    domain text NOT NULL UNIQUE,
    public_url text NOT NULL,
    upstream_url text NOT NULL,
    policy text NOT NULL CHECK (policy IN ('public','authenticated','allowlist')),
    enabled boolean NOT NULL,
    insecure_skip_verify boolean NOT NULL DEFAULT false
);
CREATE TABLE site_grants (
    site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
    user_id bigint NOT NULL REFERENCES users ON DELETE CASCADE,
    PRIMARY KEY (site_id,user_id)
);

GRANT SELECT, INSERT, UPDATE ON users TO gateway_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON sites, site_grants, control_sessions TO gateway_runtime;
GRANT USAGE ON SEQUENCE users_id_seq, sites_id_seq TO gateway_runtime;
