ALTER TABLE sites
    ADD COLUMN cache_policy jsonb NOT NULL DEFAULT '{"mode":"no_store"}',
    ADD CONSTRAINT sites_cache_policy_shape CHECK (
        jsonb_typeof(cache_policy) = 'object'
        AND COALESCE(cache_policy->>'mode', '') IN ('no_store', 'follow', 'media', 'static')
        AND (NOT (cache_policy ? 'rules') OR jsonb_typeof(cache_policy->'rules') = 'array')
    ),
    ADD CONSTRAINT sites_control_no_cache_policy CHECK (
        NOT is_control OR cache_policy = '{"mode":"no_store"}'::jsonb
    );
