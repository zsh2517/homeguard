ALTER TABLE users ADD COLUMN deleted_at timestamptz,
    ADD CHECK (deleted_at IS NULL OR NOT enabled), DROP CONSTRAINT users_username_key;
CREATE UNIQUE INDEX users_live_username ON users(username) WHERE deleted_at IS NULL;

ALTER TABLE sites ADD COLUMN deleted_at timestamptz,
    ADD CHECK (deleted_at IS NULL OR NOT enabled), DROP CONSTRAINT sites_domain_key;
CREATE UNIQUE INDEX sites_live_domain ON sites(domain) WHERE deleted_at IS NULL;

ALTER TABLE site_passwords ADD COLUMN deleted_at timestamptz,
    ADD CHECK (deleted_at IS NULL OR NOT enabled), DROP CONSTRAINT site_passwords_site_id_lookup_hash_key;
CREATE UNIQUE INDEX site_passwords_live_lookup ON site_passwords(site_id,lookup_hash) WHERE deleted_at IS NULL;

ALTER TABLE site_origins DROP CONSTRAINT site_origins_pkey,
    DROP CONSTRAINT site_origins_site_id_position_key,
    ADD COLUMN id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ADD COLUMN deleted_at timestamptz;
CREATE UNIQUE INDEX site_origins_live_domain ON site_origins(domain) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX site_origins_live_position ON site_origins(site_id,position) WHERE deleted_at IS NULL;

ALTER TABLE site_grants DROP CONSTRAINT site_grants_pkey,
    ADD COLUMN id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ADD COLUMN deleted_at timestamptz;
CREATE UNIQUE INDEX site_grants_live_pair ON site_grants(site_id,user_id) WHERE deleted_at IS NULL;
CREATE INDEX site_grants_live_user ON site_grants(user_id) WHERE deleted_at IS NULL;

GRANT USAGE ON SEQUENCE site_origins_id_seq, site_grants_id_seq TO gateway_runtime;
GRANT UPDATE (deleted_at) ON site_origins TO gateway_runtime;
REVOKE DELETE ON users, sites, site_origins, site_grants, site_passwords FROM gateway_runtime;
