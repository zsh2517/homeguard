ALTER TABLE control_sessions ADD COLUMN authenticated_at timestamptz;
UPDATE control_sessions SET authenticated_at = expires_at - interval '12 hours';
ALTER TABLE control_sessions ALTER COLUMN authenticated_at SET DEFAULT now(),
    ALTER COLUMN authenticated_at SET NOT NULL;

CREATE TABLE external_consent_requests (
    token_hash text PRIMARY KEY,
    session_id text NOT NULL REFERENCES control_sessions(id) ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES external_apps(client_id),
    authorize_query text NOT NULL,
    decision text CHECK (decision IN ('allow', 'deny')),
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '10 minutes')
);
CREATE INDEX external_consent_requests_expiry ON external_consent_requests (expires_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON external_consent_requests TO gateway_runtime;
