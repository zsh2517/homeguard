ALTER TABLE audit_events
    ADD COLUMN operation text NOT NULL DEFAULT '',
    ADD COLUMN actor_id bigint,
    ADD COLUMN target_id bigint,
    ADD COLUMN target_name text NOT NULL DEFAULT '',
    ADD COLUMN settings_summary text NOT NULL DEFAULT '';
CREATE INDEX audit_events_management_idx ON audit_events (operation, id DESC) WHERE kind='management';
