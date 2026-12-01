CREATE TABLE turnstile_settings (
    singleton boolean PRIMARY KEY CHECK (singleton),
    site_key text NOT NULL DEFAULT '',
    encrypted_secret bytea,
    registration boolean NOT NULL DEFAULT false,
    login boolean NOT NULL DEFAULT false,
    site_password boolean NOT NULL DEFAULT false,
    CHECK (NOT (registration OR login OR site_password) OR (site_key <> '' AND encrypted_secret IS NOT NULL))
);
INSERT INTO turnstile_settings (singleton) VALUES (true);
GRANT SELECT, UPDATE ON turnstile_settings TO gateway_runtime;

-- Siteverify's duplicate detection is eventually consistent across its edge locations.
CREATE TABLE turnstile_redemptions (
    token_hash bytea PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
CREATE INDEX turnstile_redemptions_expiry ON turnstile_redemptions(expires_at);
GRANT SELECT, INSERT, DELETE ON turnstile_redemptions TO gateway_runtime;
