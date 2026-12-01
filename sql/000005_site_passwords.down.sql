DELETE FROM site_sessions WHERE site_password_id IS NOT NULL;
REVOKE UPDATE (expires_at) ON site_sessions FROM gateway_runtime;
ALTER TABLE site_sessions
    DROP CONSTRAINT site_sessions_password_fk,
    DROP CONSTRAINT site_sessions_auth_source,
    DROP COLUMN site_password_id,
    ALTER COLUMN control_id SET NOT NULL;
DROP TABLE site_passwords, site_password_keys;
ALTER TABLE sites
    DROP CONSTRAINT sites_auth_methods,
    DROP COLUMN password_auth,
    DROP COLUMN user_auth;
