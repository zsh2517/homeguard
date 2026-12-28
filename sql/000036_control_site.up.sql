-- The existing sites_assign_default_node trigger assigns SELF. This row has
-- no inactive login preferences, upstream credentials or group membership.
ALTER TABLE sites
    ADD COLUMN is_control boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT sites_control_shape CHECK (NOT is_control OR (
        deleted_at IS NULL AND name='HomeGuard' AND upstream_url='internal://control'
        AND (NOT enabled OR domain<>'')
        AND upstream_host_mode='upstream' AND NOT insecure_skip_verify
        AND policy='public' AND NOT user_auth AND NOT password_auth AND access_log_mode='off'
        AND private_policy IS NULL AND site_group_id IS NULL
        AND identity_headers='{}'::jsonb AND identity_key_cipher IS NULL
    ));
CREATE UNIQUE INDEX sites_single_control ON sites(is_control) WHERE is_control;
