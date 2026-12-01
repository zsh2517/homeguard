CREATE TABLE user_emails (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES users(id),
    email text NOT NULL CHECK (octet_length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    deleted_at timestamptz
);
CREATE UNIQUE INDEX user_emails_live_address ON user_emails(email) WHERE deleted_at IS NULL;
CREATE INDEX user_emails_live_user ON user_emails(user_id) WHERE deleted_at IS NULL;
GRANT SELECT, INSERT ON user_emails TO :"runtime_role";
GRANT UPDATE (deleted_at) ON user_emails TO :"runtime_role";
GRANT USAGE ON SEQUENCE user_emails_id_seq TO :"runtime_role";
