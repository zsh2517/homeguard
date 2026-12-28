ALTER TABLE sites
    ADD COLUMN path_allowlist text NOT NULL DEFAULT '',
    ADD CONSTRAINT sites_control_no_path_allowlist CHECK (NOT is_control OR path_allowlist = '');
