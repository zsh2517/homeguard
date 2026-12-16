-- Node identity, credentials, last heartbeat and site assignments remain intact.
ALTER TABLE gateway_nodes
    DROP COLUMN config_reported_at,
    DROP COLUMN reported_config;
