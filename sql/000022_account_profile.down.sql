DROP TRIGGER users_immutable_username ON users;
DROP FUNCTION keep_username();
DROP INDEX user_emails_live_primary;
ALTER TABLE user_emails DROP COLUMN is_primary;
ALTER TABLE users DROP COLUMN nickname;
