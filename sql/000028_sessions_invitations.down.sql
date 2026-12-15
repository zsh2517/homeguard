-- Keep effective expirations and invite hashes intact on downgrade.
ALTER TABLE registration_invites DROP COLUMN token_cipher;
ALTER TABLE site_sessions DROP COLUMN cookie_expires_at;
DROP TABLE session_lifetimes;
