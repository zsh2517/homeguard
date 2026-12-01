CREATE TABLE proxy_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    mode text NOT NULL CHECK (mode IN ('direct','xff','real_ip','cloudflare')),
    trusted_proxies text NOT NULL
);
INSERT INTO proxy_settings (mode, trusted_proxies) VALUES ('direct','');
GRANT SELECT, UPDATE (mode, trusted_proxies) ON proxy_settings TO gateway_runtime;
