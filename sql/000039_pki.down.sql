-- The pre-PKI schema cannot represent imported or locally issued identities.
-- Preserve every ACME job, pending switch and independent redirect setting.
DROP TRIGGER pki_added ON certificates;
DROP TRIGGER pki_removed ON certificates;
DELETE FROM site_https h USING certificates c
    WHERE c.id=h.certificate_id AND c.method IN ('imported','local')
      AND NOT h.force_https AND h.pending_certificate_id IS NULL;
UPDATE site_https h SET certificate_id=NULL FROM certificates c
    WHERE c.id=h.certificate_id AND c.method IN ('imported','local');
DELETE FROM certificates WHERE method IN ('imported','local');
SET CONSTRAINTS ALL IMMEDIATE;
ALTER TABLE certificates DROP COLUMN default_ca,
    DROP CONSTRAINT pki_kind,
    DROP CONSTRAINT pki_material,
    ADD CONSTRAINT certificates_kind_check CHECK (kind IN ('fixed','wildcard')),
    ADD CONSTRAINT certificates_method_check CHECK (method IN ('dns-01','http-01')),
    ADD CONSTRAINT certificates_domains_check CHECK (cardinality(domains) BETWEEN 1 AND 100),
    ADD CONSTRAINT certificates_check CHECK (kind<>'wildcard' OR method='dns-01'),
    ADD CONSTRAINT certificates_check1 CHECK ((chain_cipher IS NULL)=(key_cipher IS NULL) AND (key_cipher IS NULL)=(not_after IS NULL));
UPDATE node_auth_revision SET version=version+1 WHERE singleton;
