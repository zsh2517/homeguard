-- Older versions cannot represent group credentials. Remove only those
-- passwords and their site-scoped sessions, leaving local credentials intact.
DROP FUNCTION site_account_allowed(bigint,bigint);
SET CONSTRAINTS ALL IMMEDIATE;
DELETE FROM site_passwords WHERE site_group_id IS NOT NULL;
ALTER TABLE site_sessions
    DROP CONSTRAINT site_sessions_password_fk,
    ADD CONSTRAINT site_sessions_password_fk FOREIGN KEY (site_id,site_password_id)
        REFERENCES site_passwords(site_id,id) ON DELETE CASCADE;
ALTER TABLE site_passwords
    DROP CONSTRAINT password_one_owner,
    DROP COLUMN site_group_id,
    ALTER COLUMN site_id SET NOT NULL;
ALTER TABLE sites DROP COLUMN site_group_id;
DROP TABLE site_group_user_groups, site_group_users, site_user_groups, user_group_members;
DROP TABLE site_groups, user_groups;

-- Dropping group grants does not fire row triggers. Invalidate cached
-- admissions even when there were no group password sessions to delete.
UPDATE node_auth_revision SET version = version + 1, updated_by = pg_current_xact_id()
    WHERE singleton AND updated_by IS DISTINCT FROM pg_current_xact_id();
