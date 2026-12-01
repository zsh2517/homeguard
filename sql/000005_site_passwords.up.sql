ALTER TABLE sites
    ADD COLUMN user_auth boolean NOT NULL DEFAULT true,
    ADD COLUMN password_auth boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT sites_auth_methods CHECK (policy = 'public' OR user_auth OR password_auth);

CREATE TABLE site_password_keys (
    singleton boolean PRIMARY KEY CHECK (singleton),
    secret bytea NOT NULL CHECK (octet_length(secret) = 32)
);

CREATE TABLE site_passwords (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    site_id bigint NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    name text NOT NULL,
    lookup_hash bytea NOT NULL,
    ciphertext bytea NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (site_id, lookup_hash),
    UNIQUE (site_id, id)
);
ALTER TABLE site_sessions
    ALTER COLUMN control_id DROP NOT NULL,
    ADD COLUMN site_password_id bigint,
    ADD CONSTRAINT site_sessions_auth_source CHECK (num_nonnulls(control_id, site_password_id) = 1),
    ADD CONSTRAINT site_sessions_password_fk FOREIGN KEY (site_id, site_password_id)
        REFERENCES site_passwords(site_id, id) ON DELETE CASCADE;
CREATE INDEX site_sessions_password_idx ON site_sessions(site_password_id) WHERE site_password_id IS NOT NULL;

GRANT SELECT, INSERT ON site_password_keys TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON site_passwords TO :"runtime_role";
GRANT USAGE ON SEQUENCE site_passwords_id_seq TO :"runtime_role";
GRANT UPDATE (expires_at) ON site_sessions TO :"runtime_role";
