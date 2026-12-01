ALTER TABLE sites DROP CONSTRAINT sites_upstream_host_mode_check,
    ADD CONSTRAINT sites_upstream_host_mode_check CHECK (
        upstream_host_mode IN ('upstream', 'upstream_no_port', 'request', 'request_no_port', 'custom')
    );
