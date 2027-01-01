-- Share the existing key namespace and FK targets. Only server identities
-- (fixed/wildcard) may be bound to a site. A public trust anchor has no key.
ALTER TABLE certificates
    DROP CONSTRAINT certificates_kind_check,
    DROP CONSTRAINT certificates_method_check,
    DROP CONSTRAINT certificates_domains_check,
    DROP CONSTRAINT certificates_check,
    DROP CONSTRAINT certificates_check1,
    ADD COLUMN default_ca boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT pki_kind CHECK (kind IN ('fixed','wildcard','client','ca','trust')),
    ADD CONSTRAINT pki_material CHECK (
        (method IN ('dns-01','http-01') AND kind IN ('fixed','wildcard')
            AND (kind<>'wildcard' OR method='dns-01')
            AND cardinality(domains) BETWEEN 1 AND 100
            AND (chain_cipher IS NULL)=(key_cipher IS NULL)
            AND (key_cipher IS NULL)=(not_after IS NULL))
        OR (method IN ('imported','local') AND status='ready'
            AND not_after IS NOT NULL AND chain_cipher IS NOT NULL
            AND (method='imported' OR key_cipher IS NOT NULL)
            AND (kind<>'trust' OR key_cipher IS NULL))
    ),
    ADD CONSTRAINT pki_default CHECK (NOT default_ca OR (kind='ca' AND key_cipher IS NOT NULL));
CREATE UNIQUE INDEX certificates_default_ca ON certificates(staging) WHERE default_ca;
GRANT UPDATE (default_ca) ON certificates TO :"runtime_role";

-- Importing (or withdrawing) a public issuer can complete (or shorten)
-- chains already referenced by a node. Updates use the original trigger.
CREATE CONSTRAINT TRIGGER pki_added AFTER INSERT ON certificates
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.kind IN ('ca','trust'))
    EXECUTE FUNCTION bump_node_auth_revision();
CREATE CONSTRAINT TRIGGER pki_removed AFTER DELETE ON certificates
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.kind IN ('ca','trust'))
    EXECUTE FUNCTION bump_node_auth_revision();
