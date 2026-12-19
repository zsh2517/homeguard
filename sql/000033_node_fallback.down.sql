DROP TRIGGER node_fallback_changed ON gateway_nodes;
ALTER TABLE gateway_nodes
    DROP CONSTRAINT gateway_node_fallback_protocol,
    DROP COLUMN fallback_proxy_protocol,
    DROP COLUMN fallback_https_addr,
    DROP COLUMN fallback_http_url;
