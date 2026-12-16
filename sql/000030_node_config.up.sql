-- A node keeps authority over its own configuration. The controller stores
-- the last authenticated startup report, leaving old rows unknown until seen.
ALTER TABLE gateway_nodes
    ADD COLUMN reported_config jsonb,
    ADD COLUMN config_reported_at timestamptz,
    ADD CONSTRAINT gateway_node_report_complete CHECK (
        (reported_config IS NULL) = (config_reported_at IS NULL)
        AND jsonb_typeof(reported_config) = 'object');

GRANT UPDATE (reported_config, config_reported_at) ON gateway_nodes TO :"runtime_role";
