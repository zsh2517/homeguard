package store

import (
	"context"
	"database/sql"
)

// The lock and policy check must be separate statements. After a wait for
// an administrative edit, READ COMMITTED takes a fresh snapshot for the
// credential check, and the shared lock keeps it valid through the insert.
func (s *Store) beginSiteSession(ctx context.Context) (*sql.Tx, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock_shared($1)", membershipLockID); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

// OpenAccountSession rechecks the OIDC subject and the current grants before
// issuing a site cookie. The control session is always the upper time limit.
func (s *Store) OpenAccountSession(ctx context.Context, siteID, userID int64, controlID, sessionHash string) (username string, allowed bool, maxAge int, err error) {
	tx, err := s.beginSiteSession(ctx)
	if err != nil {
		return "", false, 0, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `WITH actor AS (
        SELECT c.id,LEAST(c.expires_at,statement_timestamp()+l.site_minutes*interval '1 minute') AS expires_at,u.username,u.id AS user_id
        FROM control_sessions c JOIN users u ON u.id=c.user_id CROSS JOIN session_lifetimes l
        WHERE l.singleton AND c.id=$3 AND u.id=$4 AND u.enabled AND u.deleted_at IS NULL AND c.expires_at>statement_timestamp()
        FOR SHARE OF c,u
    ), issued AS (
        INSERT INTO site_sessions(id,site_id,control_id,expires_at)
        SELECT $1,s.id,a.id,a.expires_at FROM sites s, actor a
        WHERE s.id=$2 AND site_account_allowed(s.id,a.user_id)
        FOR SHARE OF s RETURNING 1)
    SELECT username,EXISTS(SELECT FROM issued),CEIL(EXTRACT(epoch FROM expires_at-statement_timestamp()))::int
    FROM actor`, sessionHash, siteID, controlID, userID).Scan(&username, &allowed, &maxAge)
	if err != nil || !allowed {
		return username, false, 0, err
	}
	if err = tx.Commit(); err != nil {
		return username, false, 0, err
	}
	return username, true, maxAge, nil
}
