package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"homelab-gateway/internal/audit"
)

var ErrExternalEmailRequired = errors.New("external login requires an email address")

// ExternalProviders returns the issuer originally approved by this user. A new
// issuer configured under an existing provider ID requires a fresh opt-in.
func (s *Store) ExternalProviders(ctx context.Context, userID int64) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT provider_id,issuer FROM user_external_providers WHERE user_id=$1 AND enabled", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]string)
	for rows.Next() {
		var id, issuer string
		if err := rows.Scan(&id, &issuer); err != nil {
			return nil, err
		}
		result[id] = issuer
	}
	return result, rows.Err()
}

func (s *Store) SetExternalProvider(ctx context.Context, userID int64, provider, issuer string, enabled bool) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var username string
	if err = tx.QueryRowContext(ctx, "SELECT username FROM users WHERE id=$1 AND enabled AND deleted_at IS NULL FOR UPDATE", userID).Scan(&username); err != nil {
		return err
	}
	if err = ConfirmControlSession(ctx, tx, userID); err != nil {
		return err
	}
	if enabled {
		var hasEmail bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT FROM user_emails WHERE user_id=$1 AND deleted_at IS NULL)", userID).Scan(&hasEmail); err != nil {
			return err
		}
		if !hasEmail {
			return ErrExternalEmailRequired
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO user_external_providers(user_id,provider_id,issuer,enabled) VALUES ($1,$2,$3,$4)
		ON CONFLICT (user_id,provider_id) DO UPDATE SET issuer=EXCLUDED.issuer,enabled=EXCLUDED.enabled`, userID, provider, issuer, enabled)
	if err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("provider=%s enabled=%t", provider, enabled))
	return audit.CommitManagement(ctx, tx, userID, 0, username)
}

func (s *Store) LoginExternal(ctx context.Context, provider, issuer, email string) (User, IssuedSession, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return User{}, IssuedSession{}, ErrCredentials
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, IssuedSession{}, err
	}
	defer tx.Rollback()
	u, err := scanProfile(tx.QueryRowContext(ctx, "SELECT "+profileColumns+` FROM users u JOIN user_emails e ON e.user_id=u.id
		WHERE u.enabled AND u.deleted_at IS NULL AND e.email=$1 AND e.deleted_at IS NULL FOR SHARE OF u`, email))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, IssuedSession{}, ErrCredentials
	}
	if err != nil {
		return User{}, IssuedSession{}, err
	}
	// All account, address and method changes lock the user before modifying
	// settings. Re-read both grants after acquiring that lock.
	var allowed bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM user_external_providers p JOIN user_emails e ON e.user_id=p.user_id
		WHERE p.user_id=$1 AND p.provider_id=$2 AND p.issuer=$3 AND p.enabled AND e.email=$4 AND e.deleted_at IS NULL)`,
		u.ID, provider, issuer, email).Scan(&allowed)
	if err != nil {
		return User{}, IssuedSession{}, err
	}
	if !allowed {
		return User{}, IssuedSession{}, ErrCredentials
	}
	session, err := IssueControlSession(ctx, tx, u.ID)
	if err != nil {
		return User{}, IssuedSession{}, err
	}
	return u, session, tx.Commit()
}
