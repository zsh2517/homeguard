CREATE TABLE gateway_nodes (
    id bigserial PRIMARY KEY CHECK (id > 0),
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    token_hash bytea UNIQUE CHECK (octet_length(token_hash) = 32),
    token_cipher bytea,
    last_seen timestamptz,
    deleted_at timestamptz,
    CHECK ((id=1 AND token_cipher IS NULL) OR (id<>1 AND token_hash IS NOT NULL AND token_cipher IS NOT NULL)),
    CHECK (id<>1 OR deleted_at IS NULL)
);
INSERT INTO gateway_nodes (id,name) VALUES (1,'SELF');
ALTER SEQUENCE gateway_nodes_id_seq RESTART WITH 2;
CREATE UNIQUE INDEX gateway_nodes_active_name ON gateway_nodes (lower(name)) WHERE deleted_at IS NULL;
GRANT SELECT, INSERT ON gateway_nodes TO :"runtime_role";
GRANT UPDATE (name,token_hash,token_cipher,last_seen,deleted_at) ON gateway_nodes TO :"runtime_role";
GRANT USAGE ON SEQUENCE gateway_nodes_id_seq TO :"runtime_role";

CREATE TABLE site_gateway_nodes (
    site_id bigint NOT NULL REFERENCES sites(id),
    node_id bigint NOT NULL REFERENCES gateway_nodes(id),
    deleted_at timestamptz,
    PRIMARY KEY (site_id, node_id)
);
CREATE INDEX site_gateway_nodes_by_node ON site_gateway_nodes (node_id, site_id) WHERE deleted_at IS NULL;
GRANT SELECT, INSERT ON site_gateway_nodes TO :"runtime_role";
GRANT UPDATE (deleted_at) ON site_gateway_nodes TO :"runtime_role";
INSERT INTO site_gateway_nodes (site_id,node_id) SELECT id,1 FROM sites WHERE deleted_at IS NULL;
CREATE FUNCTION assign_default_gateway_node() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO site_gateway_nodes (site_id,node_id) VALUES (NEW.id,1);
    RETURN NEW;
END;
$$;
CREATE TRIGGER sites_assign_default_node AFTER INSERT ON sites
    FOR EACH ROW EXECUTE FUNCTION assign_default_gateway_node();

-- A checkpoint advances in the same transaction as changes affecting an edge's
-- authorization decisions. Heartbeat writes do not invalidate those decisions.
CREATE TABLE node_auth_revision (
    singleton boolean PRIMARY KEY CHECK (singleton),
    version bigint NOT NULL,
    updated_by xid8
);
INSERT INTO node_auth_revision (singleton,version) VALUES (true, 1);
GRANT SELECT, UPDATE (version,updated_by) ON node_auth_revision TO :"runtime_role";
CREATE FUNCTION bump_node_auth_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE node_auth_revision SET version = version + 1, updated_by = pg_current_xact_id()
    WHERE singleton AND updated_by IS DISTINCT FROM pg_current_xact_id();
    RETURN NULL;
END;
$$;
DO $$
DECLARE source text;
BEGIN
    FOREACH source IN ARRAY ARRAY['users', 'user_emails', 'control_sessions', 'site_sessions',
        'site_passwords', 'site_grants', 'sites', 'site_origins', 'site_gateway_nodes', 'system_misc']
    LOOP
        EXECUTE format('CREATE CONSTRAINT TRIGGER node_auth_changed AFTER INSERT OR UPDATE OR DELETE ON %I
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION bump_node_auth_revision()', source);
    END LOOP;
END;
$$;
CREATE CONSTRAINT TRIGGER node_auth_changed AFTER UPDATE ON gateway_nodes
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.deleted_at IS DISTINCT FROM NEW.deleted_at OR OLD.token_hash IS DISTINCT FROM NEW.token_hash)
    EXECUTE FUNCTION bump_node_auth_revision();
