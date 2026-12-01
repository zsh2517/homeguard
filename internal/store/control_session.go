package store

import (
	"context"
	"database/sql"
)

type controlSessionKey struct{}

func WithControlSession(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, controlSessionKey{}, id)
}

// ConfirmControlSession rechecks the authenticated session before changing a
// login method. Call it after locking the account so a password reset, disable
// or concurrent sign-out cannot leave a newly enrolled credential behind.
func ConfirmControlSession(ctx context.Context, tx *sql.Tx, userID int64) error {
	id, _ := ctx.Value(controlSessionKey{}).(string)
	if id == "" {
		return sql.ErrNoRows
	}
	var active bool
	return tx.QueryRowContext(ctx, `SELECT true FROM control_sessions
		WHERE id=$1 AND user_id=$2 AND expires_at>clock_timestamp() FOR SHARE`, id, userID).Scan(&active)
}
