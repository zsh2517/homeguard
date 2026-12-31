ALTER TABLE sites DROP COLUMN cache_policy;

-- Invalidate snapshots that still carry per-site cache rules.
UPDATE node_auth_revision SET version = version + 1, updated_by = pg_current_xact_id()
    WHERE singleton AND updated_by IS DISTINCT FROM pg_current_xact_id();
