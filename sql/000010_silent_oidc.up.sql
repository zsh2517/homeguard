ALTER TABLE oidc_requests ADD COLUMN silent boolean NOT NULL DEFAULT false,
    ADD COLUMN login_notice text NOT NULL DEFAULT '';
