-- Public sites keep the most recent private configuration separately from
-- the active login flags. Existing sites and archived grants are untouched.
ALTER TABLE sites
    ADD COLUMN private_policy text,
    ADD COLUMN private_user_auth boolean,
    ADD COLUMN private_password_auth boolean,
    ADD CONSTRAINT sites_private_access CHECK (
        num_nonnulls(private_policy, private_user_auth, private_password_auth) = 0 OR
        (num_nonnulls(private_policy, private_user_auth, private_password_auth) = 3
         AND policy = 'public' AND private_policy IN ('allowlist', 'authenticated')
         AND (private_user_auth OR private_password_auth))
    );
