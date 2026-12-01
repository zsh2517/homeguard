DO $$
DECLARE source text;
BEGIN
    FOREACH source IN ARRAY ARRAY['users', 'user_emails', 'control_sessions', 'site_sessions',
        'site_passwords', 'site_grants', 'sites', 'site_origins', 'site_gateway_nodes', 'system_misc', 'gateway_nodes']
    LOOP
        EXECUTE format('DROP TRIGGER node_auth_changed ON %I', source);
    END LOOP;
END;
$$;
DROP FUNCTION bump_node_auth_revision();
DROP TABLE node_auth_revision;
DROP TRIGGER sites_assign_default_node ON sites;
DROP FUNCTION assign_default_gateway_node();
DROP TABLE site_gateway_nodes;
DROP TABLE gateway_nodes;
