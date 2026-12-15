CREATE TABLE user_groups (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 160),
    deleted_at timestamptz
);
CREATE UNIQUE INDEX user_groups_live_name ON user_groups(lower(name)) WHERE deleted_at IS NULL;

CREATE TABLE site_groups (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 160),
    policy text NOT NULL CHECK (policy IN ('public','authenticated','allowlist')),
    user_auth boolean NOT NULL,
    password_auth boolean NOT NULL,
    private_policy text,
    private_user_auth boolean,
    private_password_auth boolean,
    deleted_at timestamptz,
    CHECK (policy = 'public' OR user_auth OR password_auth),
    CHECK (num_nonnulls(private_policy, private_user_auth, private_password_auth) = 0 OR
           (num_nonnulls(private_policy, private_user_auth, private_password_auth) = 3
            AND policy = 'public' AND private_policy IN ('allowlist','authenticated')
            AND (private_user_auth OR private_password_auth)))
);
CREATE UNIQUE INDEX site_groups_live_name ON site_groups(lower(name)) WHERE deleted_at IS NULL;
ALTER TABLE sites ADD COLUMN site_group_id bigint REFERENCES site_groups(id);
CREATE INDEX sites_group_idx ON sites(site_group_id) WHERE site_group_id IS NOT NULL AND deleted_at IS NULL;

CREATE TABLE user_group_members (
    user_group_id bigint NOT NULL REFERENCES user_groups(id),
    user_id bigint NOT NULL REFERENCES users(id),
    PRIMARY KEY(user_group_id,user_id)
);
CREATE INDEX user_group_members_user ON user_group_members(user_id);

CREATE TABLE site_user_groups (
    site_id bigint NOT NULL REFERENCES sites(id),
    user_group_id bigint NOT NULL REFERENCES user_groups(id),
    PRIMARY KEY(site_id,user_group_id)
);
CREATE INDEX site_user_groups_group ON site_user_groups(user_group_id);

CREATE TABLE site_group_users (
    site_group_id bigint NOT NULL REFERENCES site_groups(id),
    user_id bigint NOT NULL REFERENCES users(id),
    PRIMARY KEY(site_group_id,user_id)
);
CREATE INDEX site_group_users_user ON site_group_users(user_id);

CREATE TABLE site_group_user_groups (
    site_group_id bigint NOT NULL REFERENCES site_groups(id),
    user_group_id bigint NOT NULL REFERENCES user_groups(id),
    PRIMARY KEY(site_group_id,user_group_id)
);
CREATE INDEX site_group_user_groups_group ON site_group_user_groups(user_group_id);

GRANT SELECT, INSERT, UPDATE ON user_groups, site_groups TO :"runtime_role";
GRANT USAGE ON SEQUENCE user_groups_id_seq, site_groups_id_seq TO :"runtime_role";
GRANT SELECT, INSERT, DELETE ON user_group_members, site_user_groups, site_group_users, site_group_user_groups TO :"runtime_role";

-- Passwords share the existing ID space for audit correlation. Each belongs to
-- exactly one site or group. A session always belongs to a single actual site.
ALTER TABLE site_passwords
    ALTER COLUMN site_id DROP NOT NULL,
    ADD COLUMN site_group_id bigint REFERENCES site_groups(id),
    ADD CONSTRAINT password_one_owner CHECK (num_nonnulls(site_id,site_group_id) = 1);
CREATE UNIQUE INDEX site_group_passwords_live_lookup ON site_passwords(site_group_id,lookup_hash)
    WHERE site_group_id IS NOT NULL AND deleted_at IS NULL;
ALTER TABLE site_sessions
    DROP CONSTRAINT site_sessions_password_fk,
    ADD CONSTRAINT site_sessions_password_fk FOREIGN KEY (site_password_id) REFERENCES site_passwords(id) ON DELETE CASCADE;

-- All grant consumers, including OIDC redemption and existing sessions, use
-- the same account predicate. An inactive source never contributes grants.
CREATE FUNCTION site_account_allowed(target_site bigint, account bigint) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT EXISTS(
    SELECT FROM sites s LEFT JOIN site_groups g ON g.id=s.site_group_id AND g.deleted_at IS NULL
    WHERE s.id=target_site AND s.enabled AND s.deleted_at IS NULL AND
      -- Preserve legacy ungrouped public sites with explicit login flags.
      -- Public overlays do not issue or validate either private method.
      (g.id IS NULL OR (s.policy<>'public' AND g.policy<>'public')) AND
      ((s.user_auth AND
         (s.policy IN ('public','authenticated')
           OR EXISTS(SELECT FROM site_grants x WHERE x.site_id=s.id AND x.user_id=account AND x.deleted_at IS NULL)
           OR EXISTS(SELECT FROM site_user_groups x JOIN user_group_members m USING(user_group_id)
                     WHERE x.site_id=s.id AND m.user_id=account)))
        OR (g.user_auth AND
         (g.policy='authenticated'
           OR EXISTS(SELECT FROM site_group_users x WHERE x.site_group_id=g.id AND x.user_id=account)
           OR EXISTS(SELECT FROM site_group_user_groups x JOIN user_group_members m USING(user_group_id)
                     WHERE x.site_group_id=g.id AND m.user_id=account))))
  )
$$;
REVOKE ALL ON FUNCTION site_account_allowed(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION site_account_allowed(bigint,bigint) TO :"runtime_role";

DO $$
DECLARE source text;
BEGIN
    FOREACH source IN ARRAY ARRAY['user_groups','site_groups','user_group_members',
                                  'site_user_groups','site_group_users','site_group_user_groups']
    LOOP
        EXECUTE format('CREATE CONSTRAINT TRIGGER node_auth_changed AFTER INSERT OR UPDATE OR DELETE ON %I
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION bump_node_auth_revision()', source);
    END LOOP;
END;
$$;
