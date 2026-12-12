-- Version 25 has no inactive login preferences. Keep the effective policy,
-- current login flags, grants and independent passwords unchanged.
ALTER TABLE sites
    DROP CONSTRAINT sites_private_access,
    DROP COLUMN private_policy,
    DROP COLUMN private_user_auth,
    DROP COLUMN private_password_auth;
