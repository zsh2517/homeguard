ALTER TABLE users ADD COLUMN nickname text NOT NULL DEFAULT '';
ALTER TABLE user_emails ADD COLUMN is_primary boolean NOT NULL DEFAULT false;

-- Use the same ordering as the single email previously returned by the gateway.
UPDATE user_emails e SET is_primary = true FROM (
    SELECT DISTINCT ON (user_id) id FROM user_emails
    WHERE deleted_at IS NULL ORDER BY user_id, email, id
) first_address WHERE e.id = first_address.id;
CREATE UNIQUE INDEX user_emails_live_primary ON user_emails(user_id)
    WHERE is_primary AND deleted_at IS NULL;
GRANT UPDATE (is_primary) ON user_emails TO gateway_runtime;

CREATE FUNCTION keep_username() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'username cannot be changed' USING ERRCODE = '23514';
END;
$$;
CREATE TRIGGER users_immutable_username BEFORE UPDATE OF username ON users
FOR EACH ROW WHEN (OLD.username IS DISTINCT FROM NEW.username) EXECUTE FUNCTION keep_username();
