CREATE TABLE external_apps (
    id bigserial PRIMARY KEY,
    client_id text NOT NULL UNIQUE,
    name text NOT NULL,
    client_type text NOT NULL CHECK (client_type IN ('confidential', 'public')),
    secret_hash text NOT NULL DEFAULT '',
    subject_source text NOT NULL CHECK (subject_source IN ('id', 'username', 'instance', 'app')),
    consent_policy text NOT NULL CHECK (consent_policy IN ('always', 'first', 'never')),
    redirect_uris text[] NOT NULL CHECK (cardinality(redirect_uris) > 0),
    post_logout_redirect_uris text[] NOT NULL DEFAULT '{}',
    initiate_login_uri text NOT NULL DEFAULT '',
    all_users boolean NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    deleted_at timestamptz,
    CHECK ((client_type = 'public') = (secret_hash = ''))
);
-- The runtime can edit metadata and rotate a secret, but cannot change the
-- identity namespace, client identifier, or client authentication method.
GRANT SELECT, INSERT ON external_apps TO :"runtime_role";
GRANT UPDATE (name, secret_hash, consent_policy, redirect_uris, post_logout_redirect_uris,
              initiate_login_uri, all_users, enabled, deleted_at) ON external_apps TO :"runtime_role";
GRANT USAGE, SELECT ON SEQUENCE external_apps_id_seq TO :"runtime_role";

CREATE TABLE external_app_users (
    client_id text NOT NULL REFERENCES external_apps(client_id),
    user_id bigint NOT NULL REFERENCES users(id),
    deleted_at timestamptz,
    PRIMARY KEY (client_id, user_id)
);
CREATE TABLE external_subjects (
    namespace text NOT NULL,
    user_id bigint NOT NULL REFERENCES users(id),
    subject text NOT NULL,
    PRIMARY KEY (namespace, user_id),
    UNIQUE (subject)
);
CREATE TABLE external_consents (
    client_id text NOT NULL REFERENCES external_apps(client_id),
    user_id bigint NOT NULL REFERENCES users(id),
    scopes text[] NOT NULL,
    deleted_at timestamptz,
    PRIMARY KEY (client_id, user_id)
);
GRANT SELECT, INSERT, UPDATE ON external_app_users, external_consents TO :"runtime_role";
GRANT SELECT, INSERT ON external_subjects TO :"runtime_role";
