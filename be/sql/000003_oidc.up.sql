CREATE TABLE oidc_keys (
    singleton boolean PRIMARY KEY CHECK (singleton),
    private_der bytea NOT NULL
);
CREATE TABLE oidc_grants (
    id text PRIMARY KEY,
    code_hash text NOT NULL UNIQUE,
    control_id text NOT NULL REFERENCES control_sessions(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    consumed boolean NOT NULL DEFAULT false,
    payload jsonb NOT NULL
);
CREATE INDEX oidc_grants_expires ON oidc_grants(expires_at);
CREATE TABLE oidc_requests (
    state_hash text PRIMARY KEY,
    browser_hash text NOT NULL,
    site_id bigint NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    nonce text NOT NULL,
    verifier text NOT NULL,
    return_path text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '5 minutes'
);
CREATE INDEX oidc_requests_expires ON oidc_requests(expires_at);
CREATE TABLE site_sessions (
    id text PRIMARY KEY,
    site_id bigint NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    control_id text NOT NULL REFERENCES control_sessions(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX site_sessions_control ON site_sessions(control_id);
CREATE INDEX site_sessions_expires ON site_sessions(expires_at);
GRANT SELECT, INSERT ON oidc_keys TO gateway_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON oidc_grants TO gateway_runtime;
GRANT SELECT, INSERT, DELETE ON oidc_requests, site_sessions TO gateway_runtime;
