DROP TRIGGER l4_rules_changed ON gateway_nodes;
DROP TABLE gateway_l4_certificates, gateway_l4_features;
ALTER TABLE gateway_nodes DROP COLUMN l4_config, DROP COLUMN l4_policy, DROP COLUMN l4_revision,
    DROP COLUMN l4_applied, DROP COLUMN l4_issue;
UPDATE node_auth_revision SET version=version+1, updated_by=pg_current_xact_id()
    WHERE singleton AND updated_by IS DISTINCT FROM pg_current_xact_id();
