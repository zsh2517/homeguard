ALTER TABLE sites
    ADD COLUMN upstream_host_mode text NOT NULL DEFAULT 'upstream'
        CHECK (upstream_host_mode IN ('upstream', 'request', 'custom')),
    ADD COLUMN upstream_host text NOT NULL DEFAULT '',
    ADD CONSTRAINT sites_custom_upstream_host
        CHECK ((upstream_host_mode = 'custom') = (upstream_host <> ''));
