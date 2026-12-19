-- The controller holds the only copy of the AES key. A sealed marker detects a
-- changed key before any provider, ACME account or certificate can be written.
CREATE TABLE certificate_key_check (
    singleton boolean PRIMARY KEY CHECK (singleton),
    marker bytea NOT NULL
);
CREATE TABLE acme_accounts (
    staging boolean PRIMARY KEY,
    key_cipher bytea NOT NULL
);
GRANT SELECT, INSERT ON certificate_key_check, acme_accounts TO :"runtime_role";

CREATE TABLE dns_providers (
    id bigserial PRIMARY KEY,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    kind text NOT NULL CHECK (kind IN ('cloudflare','alidns','tencentcloud','dynadot')),
    access_key text NOT NULL,
    secret_cipher bytea NOT NULL
);
CREATE UNIQUE INDEX dns_providers_name ON dns_providers(lower(name));
CREATE TABLE dns_zones (
    id bigserial PRIMARY KEY,
    domain text UNIQUE NOT NULL CHECK (length(domain) BETWEEN 1 AND 253 AND domain=lower(domain)),
    provider_id bigint NOT NULL REFERENCES dns_providers(id)
);
CREATE INDEX dns_zones_provider ON dns_zones(provider_id);
GRANT SELECT, INSERT, DELETE ON dns_providers, dns_zones TO :"runtime_role";
GRANT UPDATE (name,access_key,secret_cipher) ON dns_providers TO :"runtime_role";
GRANT UPDATE (domain,provider_id) ON dns_zones TO :"runtime_role";

-- Each row is also a durable issuance job. An attempt number fences expired
-- workers. Failed renewals leave the last unexpired material intact.
CREATE TABLE certificates (
    id bigserial PRIMARY KEY,
    staging boolean NOT NULL,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    kind text NOT NULL CHECK (kind IN ('fixed','wildcard')),
    method text NOT NULL CHECK (method IN ('dns-01','http-01')),
    domains text[] NOT NULL CHECK (cardinality(domains) BETWEEN 1 AND 100),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','issuing','ready','failed')),
    next_attempt timestamptz NOT NULL DEFAULT now(),
    attempt bigint NOT NULL DEFAULT 0,
    last_error text NOT NULL DEFAULT '',
    not_after timestamptz,
    chain_cipher bytea,
    key_cipher bytea,
    CHECK (kind <> 'wildcard' OR method='dns-01'),
    CHECK ((chain_cipher IS NULL)=(key_cipher IS NULL) AND (key_cipher IS NULL)=(not_after IS NULL)),
    UNIQUE (id,staging)
);
CREATE UNIQUE INDEX certificates_name ON certificates(staging,lower(name));
CREATE INDEX certificates_queue ON certificates(staging,next_attempt,id);
GRANT SELECT, INSERT ON certificates TO :"runtime_role";
GRANT UPDATE (status,next_attempt,attempt,last_error,not_after,chain_cipher,key_cipher) ON certificates TO :"runtime_role";
GRANT USAGE ON SEQUENCE dns_providers_id_seq, dns_zones_id_seq, certificates_id_seq TO :"runtime_role";

CREATE TABLE certificate_nodes (
    certificate_id bigint NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    node_id bigint NOT NULL REFERENCES gateway_nodes(id),
    PRIMARY KEY(certificate_id,node_id)
);
-- Separate from sites so a site copy cannot inherit TLS credentials. Existing
-- sites have no binding and do not redirect. A proxy may terminate TLS itself.
CREATE TABLE site_https (
    site_id bigint NOT NULL REFERENCES sites(id),
    staging boolean NOT NULL,
    certificate_id bigint,
    force_https boolean NOT NULL,
    -- A quick request must leave the current key and redirect in service
    -- until the replacement is issued. Manual edits cancel the switch.
    pending_certificate_id bigint,
    pending_force_https boolean NOT NULL DEFAULT false,
    PRIMARY KEY(site_id,staging),
    FOREIGN KEY (certificate_id,staging) REFERENCES certificates(id,staging),
    FOREIGN KEY (pending_certificate_id,staging) REFERENCES certificates(id,staging),
    CHECK (certificate_id IS NOT NULL OR force_https OR pending_certificate_id IS NOT NULL),
    CHECK (pending_certificate_id IS NOT NULL OR NOT pending_force_https)
);
CREATE INDEX site_https_certificate ON site_https(certificate_id);
CREATE INDEX site_https_pending ON site_https(pending_certificate_id) WHERE pending_certificate_id IS NOT NULL;
GRANT SELECT, INSERT, DELETE ON certificate_nodes, site_https TO :"runtime_role";
GRANT UPDATE (certificate_id,force_https,pending_certificate_id,pending_force_https) ON site_https TO :"runtime_role";
GRANT DELETE ON certificates TO :"runtime_role";

CREATE CONSTRAINT TRIGGER node_auth_changed AFTER INSERT OR UPDATE OR DELETE ON site_https
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION bump_node_auth_revision();
CREATE CONSTRAINT TRIGGER node_auth_changed AFTER INSERT OR DELETE ON certificate_nodes
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION bump_node_auth_revision();
CREATE CONSTRAINT TRIGGER node_auth_changed AFTER UPDATE ON certificates
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (OLD.key_cipher IS DISTINCT FROM NEW.key_cipher OR OLD.chain_cipher IS DISTINCT FROM NEW.chain_cipher)
    EXECUTE FUNCTION bump_node_auth_revision();
