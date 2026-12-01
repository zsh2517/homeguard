ALTER TABLE sites
    ADD COLUMN identity_headers jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(identity_headers) = 'object'),
    ADD COLUMN identity_key_cipher bytea;
