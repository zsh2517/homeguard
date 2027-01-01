-- Local sockets are synthesized from the authenticated startup report. No
-- localhost assumptions, generated rules or listeners are needed to upgrade.
ALTER TABLE gateway_nodes
    ADD COLUMN l4_policy jsonb,
    ADD COLUMN l4_config jsonb NOT NULL DEFAULT '{"listeners":[]}' CHECK (jsonb_typeof(l4_config)='object'),
    ADD COLUMN l4_revision bigint NOT NULL DEFAULT 0,
    ADD COLUMN l4_applied bigint NOT NULL DEFAULT 0,
    ADD COLUMN l4_issue text NOT NULL DEFAULT '';
GRANT UPDATE (l4_policy,l4_config,l4_revision,l4_applied,l4_issue) ON gateway_nodes TO :"runtime_role";

CREATE TABLE gateway_l4_features (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 0,
    features jsonb NOT NULL CHECK (jsonb_typeof(features)='array')
);
INSERT INTO gateway_l4_features(features) VALUES
    ('[{"id":"socks5","kind":"socks5","name":"SOCKS5"},{"id":"http","kind":"http","name":"HTTP"}]');
GRANT SELECT, UPDATE (features,revision) ON gateway_l4_features TO :"runtime_role";

CREATE TABLE gateway_l4_certificates (
    node_id bigint NOT NULL REFERENCES gateway_nodes(id) ON DELETE CASCADE,
    cert_id bigint NOT NULL REFERENCES certificates(id) ON DELETE RESTRICT,
    purpose text NOT NULL CHECK (purpose IN ('server','client','trust')),
    PRIMARY KEY (node_id,cert_id,purpose)
);
CREATE INDEX gateway_l4_cert_by_id ON gateway_l4_certificates(cert_id);
GRANT SELECT, INSERT, DELETE ON gateway_l4_certificates TO :"runtime_role";

CREATE CONSTRAINT TRIGGER l4_rules_changed AFTER UPDATE ON gateway_nodes
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (NEW.l4_revision IS DISTINCT FROM OLD.l4_revision)
    EXECUTE FUNCTION bump_node_auth_revision();
