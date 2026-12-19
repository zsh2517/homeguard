-- Only managed TLS state is discarded. Original site settings, aliases, node
-- assignments and node identities are untouched.
DROP TABLE site_https, certificate_nodes;
DROP TABLE certificates, dns_zones;
DROP TABLE dns_providers, acme_accounts, certificate_key_check;
UPDATE node_auth_revision SET version=version+1 WHERE singleton;
