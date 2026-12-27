CREATE INDEX access_logs_user_idx ON access_logs(username, id DESC) WHERE username <> '';
CREATE INDEX audit_events_site_id_idx ON audit_events(site_id, id DESC) WHERE site_id IS NOT NULL;
