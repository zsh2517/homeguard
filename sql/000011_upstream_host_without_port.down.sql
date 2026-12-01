-- Older gateways can still use the same Host source, including its port.
UPDATE sites
SET upstream_host_mode = CASE upstream_host_mode
    WHEN 'upstream_no_port' THEN 'upstream'
    WHEN 'request_no_port' THEN 'request'
END
WHERE upstream_host_mode IN ('upstream_no_port', 'request_no_port');

ALTER TABLE sites DROP CONSTRAINT sites_upstream_host_mode_check,
    ADD CONSTRAINT sites_upstream_host_mode_check
        CHECK (upstream_host_mode IN ('upstream', 'request', 'custom'));
