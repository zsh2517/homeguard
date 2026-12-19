-- Existing and newly registered nodes do not forward unmatched traffic by default.
ALTER TABLE gateway_nodes
    ADD COLUMN fallback_http_url text NOT NULL DEFAULT '',
    ADD COLUMN fallback_https_addr text NOT NULL DEFAULT '',
    ADD COLUMN fallback_proxy_protocol text NOT NULL DEFAULT '',
    ADD CONSTRAINT gateway_node_fallback_protocol CHECK (
        fallback_proxy_protocol = '' OR
        (fallback_https_addr <> '' AND fallback_proxy_protocol IN ('v1', 'v2')));

GRANT UPDATE (fallback_http_url, fallback_https_addr, fallback_proxy_protocol)
    ON gateway_nodes TO :"runtime_role";

-- Do not invalidate snapshots for heartbeats or unchanged saves.
CREATE CONSTRAINT TRIGGER node_fallback_changed AFTER UPDATE ON gateway_nodes
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.fallback_http_url IS DISTINCT FROM NEW.fallback_http_url
        OR OLD.fallback_https_addr IS DISTINCT FROM NEW.fallback_https_addr
        OR OLD.fallback_proxy_protocol IS DISTINCT FROM NEW.fallback_proxy_protocol)
    EXECUTE FUNCTION bump_node_auth_revision();
