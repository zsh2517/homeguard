DROP INDEX audit_events_management_idx;
ALTER TABLE audit_events DROP COLUMN operation, DROP COLUMN actor_id, DROP COLUMN target_id, DROP COLUMN target_name, DROP COLUMN settings_summary;
