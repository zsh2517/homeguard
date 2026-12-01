-- Older binaries have no way to hide archived identities or distinguish reused names.
DO $$
BEGIN
    IF EXISTS (SELECT FROM users WHERE deleted_at IS NOT NULL)
        OR EXISTS (SELECT FROM sites WHERE deleted_at IS NOT NULL)
        OR EXISTS (SELECT FROM site_passwords WHERE deleted_at IS NOT NULL)
        OR EXISTS (SELECT FROM site_origins WHERE deleted_at IS NOT NULL)
        OR EXISTS (SELECT FROM site_grants WHERE deleted_at IS NOT NULL) THEN
        RAISE EXCEPTION 'Archived records exist. Use a pre-migration backup to roll back without restoring deleted access.';
    END IF;
END $$;

DROP INDEX site_grants_live_pair, site_grants_live_user, site_origins_live_domain, site_origins_live_position,
    site_passwords_live_lookup, sites_live_domain, users_live_username;
ALTER TABLE site_grants DROP COLUMN id, DROP COLUMN deleted_at, ADD PRIMARY KEY(site_id,user_id);
ALTER TABLE site_origins DROP COLUMN id, DROP COLUMN deleted_at, ADD PRIMARY KEY(domain), ADD UNIQUE(site_id,position);
ALTER TABLE site_passwords DROP COLUMN deleted_at, ADD UNIQUE(site_id,lookup_hash);
ALTER TABLE sites DROP COLUMN deleted_at, ADD UNIQUE(domain);
ALTER TABLE users DROP COLUMN deleted_at, ADD UNIQUE(username);
GRANT DELETE ON sites, site_origins, site_grants, site_passwords TO :"runtime_role";
