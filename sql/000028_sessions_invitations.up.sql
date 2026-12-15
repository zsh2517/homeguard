-- Apply the configured durations to new sessions only.
CREATE TABLE session_lifetimes (
    singleton boolean PRIMARY KEY CHECK (singleton),
    control_minutes integer NOT NULL CHECK (control_minutes BETWEEN 1 AND 525600),
    site_minutes integer NOT NULL CHECK (site_minutes BETWEEN 1 AND 525600)
);
INSERT INTO session_lifetimes VALUES (true,720,720);
GRANT SELECT, UPDATE (control_minutes, site_minutes) ON session_lifetimes TO :"runtime_role";

-- Password sessions may need to report that a credential expired before the
-- cookie. A NULL expiry retains the legacy pruning rule for existing cookies.
ALTER TABLE site_sessions ADD COLUMN cookie_expires_at timestamptz;
-- Legacy invites still verify by hash. There is no plaintext to backfill.
ALTER TABLE registration_invites ADD COLUMN token_cipher bytea;
