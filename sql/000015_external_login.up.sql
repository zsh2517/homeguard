CREATE TABLE user_external_providers (
    user_id bigint NOT NULL REFERENCES users(id),
    provider_id text NOT NULL,
    issuer text NOT NULL,
    enabled boolean NOT NULL,
    PRIMARY KEY (user_id, provider_id)
);
GRANT SELECT, INSERT, UPDATE ON user_external_providers TO gateway_runtime;

-- Clearing the last address also withdraws opt-in. Adding an address later does
-- not silently restore a previously enabled external sign-in method.
CREATE FUNCTION disable_external_login_without_email() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM user_emails WHERE user_id = NEW.user_id AND deleted_at IS NULL) THEN
        UPDATE user_external_providers SET enabled = false WHERE user_id = NEW.user_id AND enabled;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER user_email_withdraws_external_login
AFTER UPDATE OF deleted_at ON user_emails FOR EACH ROW
WHEN (OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL)
EXECUTE FUNCTION disable_external_login_without_email();

CREATE TABLE external_login_requests (
    state_hash bytea PRIMARY KEY,
    browser_hash bytea NOT NULL,
    provider_id text NOT NULL,
    issuer text NOT NULL,
    client_id text NOT NULL,
    nonce text NOT NULL,
    verifier text NOT NULL,
    continuation text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX external_login_requests_expiry ON external_login_requests(expires_at);
GRANT SELECT, INSERT, DELETE ON external_login_requests TO gateway_runtime;
