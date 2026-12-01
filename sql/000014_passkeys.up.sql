ALTER TABLE users ADD COLUMN passkey_handle uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE;

CREATE TABLE passkeys (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES users(id),
    rp_id text NOT NULL,
    credential_id bytea NOT NULL,
    credential jsonb NOT NULL,
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
    discoverable boolean NOT NULL,
    deleted_at timestamptz,
    UNIQUE (rp_id, credential_id)
);
CREATE INDEX passkeys_by_user ON passkeys (user_id) WHERE deleted_at IS NULL;
GRANT SELECT, INSERT, UPDATE ON passkeys TO :"runtime_role";
GRANT USAGE ON SEQUENCE passkeys_id_seq TO :"runtime_role";

CREATE TABLE passkey_challenges (
    id text PRIMARY KEY,
    binding bytea NOT NULL,
    purpose text NOT NULL,
    payload jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX passkey_challenges_expiry ON passkey_challenges(expires_at);
GRANT SELECT, INSERT, DELETE ON passkey_challenges TO :"runtime_role";
