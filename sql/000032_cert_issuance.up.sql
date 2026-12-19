-- Keep one snapshot per claim, independent of the lifetime of a certificate.
-- Version 31 has no reliable start/end times, so do not invent past attempts.
CREATE TABLE certificate_issuances (
    id bigserial PRIMARY KEY,
    certificate_id bigint NOT NULL,
    attempt bigint NOT NULL CHECK (attempt > 0),
    name text NOT NULL,
    kind text NOT NULL,
    method text NOT NULL,
    staging boolean NOT NULL,
    domains text[] NOT NULL,
    reason text NOT NULL CHECK (reason IN ('initial','manual','renewal','retry','recovered')),
    status text NOT NULL DEFAULT 'issuing' CHECK (status IN ('issuing','success','failed','interrupted')),
    started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    finished_at timestamptz,
    not_after timestamptz,
    last_error text NOT NULL DEFAULT '' CHECK (length(last_error) <= 512),
    UNIQUE (certificate_id,attempt),
    CHECK ((status='issuing') = (finished_at IS NULL)),
    CHECK ((status='success') = (not_after IS NOT NULL))
);
GRANT SELECT ON certificate_issuances TO :"runtime_role";

-- Record the exact state transitions of the existing fenced queue. Only this
-- trigger may change history. No credential, certificate or challenge material
-- is copied. The failure message is the same public summary as on certificates.
CREATE FUNCTION record_certificate_issuance() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF OLD.status='issuing' THEN
        IF TG_OP='DELETE' OR NEW.status='pending' OR NEW.attempt<>OLD.attempt THEN
            -- An expired attempt can be reclaimed, manually retried or deleted.
            UPDATE public.certificate_issuances
               SET status='interrupted',last_error='签发任务租约已过期，未收到签发结果。',
                   finished_at=greatest(started_at,least(OLD.next_attempt,statement_timestamp()))
             WHERE certificate_id=OLD.id AND attempt=OLD.attempt AND status='issuing';
        ELSIF NEW.status IN ('ready','failed') THEN
            UPDATE public.certificate_issuances
               SET status=CASE NEW.status WHEN 'ready' THEN 'success' ELSE 'failed' END,
                   finished_at=statement_timestamp(),
                   not_after=CASE WHEN NEW.status='ready' THEN NEW.not_after END,
                   last_error=CASE WHEN NEW.status='failed' THEN left(NEW.last_error,512) ELSE '' END
             WHERE certificate_id=OLD.id AND attempt=OLD.attempt AND status='issuing';
        END IF;
    END IF;
    IF TG_OP='UPDATE' AND NEW.status='issuing' AND NEW.attempt>OLD.attempt THEN
        INSERT INTO public.certificate_issuances
            (certificate_id,attempt,name,kind,method,staging,domains,reason)
        VALUES (NEW.id,NEW.attempt,NEW.name,NEW.kind,NEW.method,NEW.staging,NEW.domains,
            CASE OLD.status
                WHEN 'ready' THEN 'renewal'
                WHEN 'failed' THEN 'retry'
                WHEN 'issuing' THEN 'recovered'
                ELSE CASE WHEN OLD.attempt=0 THEN 'initial' ELSE 'manual' END
            END);
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION record_certificate_issuance() FROM PUBLIC;
CREATE TRIGGER certificate_issuance_changed
    AFTER UPDATE OF status,attempt OR DELETE ON certificates
    FOR EACH ROW EXECUTE FUNCTION record_certificate_issuance();
