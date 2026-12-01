CREATE TABLE registration_policy (
    singleton boolean PRIMARY KEY CHECK (singleton),
    mode text NOT NULL CHECK (mode IN ('closed', 'domains', 'open')),
    domains text[] NOT NULL,
    CHECK (mode <> 'domains' OR cardinality(domains) > 0)
);
INSERT INTO registration_policy VALUES (true, 'closed', '{}');
GRANT SELECT, UPDATE (mode, domains) ON registration_policy TO gateway_runtime;

CREATE TABLE registration_invites (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_hash text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '7 days'),
    disabled_at timestamptz,
    used_at timestamptz,
    used_by bigint REFERENCES users(id),
    CHECK ((used_at IS NULL) = (used_by IS NULL))
);
GRANT SELECT, INSERT, UPDATE (expires_at, disabled_at, used_at, used_by) ON registration_invites TO gateway_runtime;
GRANT USAGE ON SEQUENCE registration_invites_id_seq TO gateway_runtime;
