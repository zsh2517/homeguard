package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"homelab-gateway/internal/audit"
)

var ErrInvalidEmail = errors.New("expected a valid email address")
var ErrEmailInUse = errors.New("email address is already in use")

// NormalizeEmail is shared with external identity matching. Accept one bare
// mailbox, never a display name, address list, or comment.
func NormalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	addr, err := mail.ParseAddress(email)
	if err != nil || len(email) > 254 || addr.Name != "" || addr.Address != email {
		return "", ErrInvalidEmail
	}
	return email, nil
}

func normalizedEmails(values []string) ([]string, error) {
	emails := make([]string, 0, len(values))
	for _, raw := range values {
		email, err := NormalizeEmail(raw)
		if err != nil {
			return nil, err
		}
		emails = append(emails, email)
	}
	slices.Sort(emails)
	return slices.Compact(emails), nil
}

const emailListSQL = `(SELECT COALESCE(json_agg(e.email ORDER BY e.email), '[]'::json)
	FROM user_emails e WHERE e.user_id=u.id AND e.deleted_at IS NULL)`

type emailReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readEmails(ctx context.Context, db emailReader, id int64) ([]string, error) {
	var raw []byte
	err := db.QueryRowContext(ctx, "SELECT "+emailListSQL+" FROM users u WHERE u.id=$1 AND u.deleted_at IS NULL", id).Scan(&raw)
	if err != nil {
		return nil, err
	}
	var emails []string
	err = json.Unmarshal(raw, &emails)
	return emails, err
}

func (s *Store) UserEmails(ctx context.Context, id int64) ([]string, error) {
	return readEmails(ctx, s.DB, id)
}

// The caller holds the account row lock. Add before archiving so a replacement
// keeps the account eligible for external login throughout the transaction.
func replaceEmails(ctx context.Context, tx *sql.Tx, id int64, values []string) ([]string, error) {
	emails, err := normalizedEmails(values)
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO user_emails(user_id,email)
		SELECT $1,address FROM unnest($2::text[]) AS addresses(address)
		WHERE NOT EXISTS (SELECT FROM user_emails WHERE user_id=$1 AND email=address AND deleted_at IS NULL)
		ORDER BY address`, id, emails)
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == "user_emails_live_address" {
			return nil, ErrEmailInUse
		}
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE user_emails SET deleted_at=now()
		WHERE user_id=$1 AND deleted_at IS NULL AND NOT (email=ANY($2::text[]))`, id, emails)
	return emails, err
}

func (s *Store) SetOwnEmails(ctx context.Context, id int64, emails []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var username string
	if err = tx.QueryRowContext(ctx, "SELECT username FROM users WHERE id=$1 AND enabled AND deleted_at IS NULL FOR UPDATE", id).Scan(&username); err != nil {
		return err
	}
	if err = ConfirmControlSession(ctx, tx, id); err != nil {
		return err
	}
	saved, err := replaceEmails(ctx, tx, id, emails)
	if err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("emails=%d", len(saved)))
	return audit.CommitManagement(ctx, tx, id, 0, username)
}
