-- Retire the built-in entry before an older gateway can treat it as a proxy.
SET CONSTRAINTS ALL IMMEDIATE;
ALTER TABLE sites DROP CONSTRAINT sites_control_shape;
DELETE FROM site_https WHERE site_id IN (SELECT id FROM sites WHERE is_control);
UPDATE site_gateway_nodes SET deleted_at=now()
    WHERE site_id IN (SELECT id FROM sites WHERE is_control) AND deleted_at IS NULL;
UPDATE site_origins SET deleted_at=now()
    WHERE site_id IN (SELECT id FROM sites WHERE is_control) AND deleted_at IS NULL;
UPDATE sites SET enabled=false, deleted_at=now() WHERE is_control;
ALTER TABLE sites DROP COLUMN is_control;
