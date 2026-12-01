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
var ErrPrimaryRequired = errors.New("a primary email is required when other email addresses are set")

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
const primaryEmailSQL = `COALESCE((SELECT e.email FROM user_emails e
	WHERE e.user_id=u.id AND e.deleted_at IS NULL AND e.is_primary), '')`

type emailReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readEmails(ctx context.Context, db emailReader, id int64) ([]string, string, error) {
	var raw []byte
	var primary string
	err := db.QueryRowContext(ctx, "SELECT "+emailListSQL+","+primaryEmailSQL+" FROM users u WHERE u.id=$1 AND u.deleted_at IS NULL", id).Scan(&raw, &primary)
	if err != nil {
		return nil, "", err
	}
	var emails []string
	err = json.Unmarshal(raw, &emails)
	return emails, primary, err
}

func (s *Store) UserEmails(ctx context.Context, id int64) ([]string, error) {
	emails, _, err := readEmails(ctx, s.DB, id)
	return emails, err
}

// The caller holds the account row lock. Add before archiving so a replacement
// keeps the account eligible for external login throughout the transaction.
func replaceEmails(ctx context.Context, tx *sql.Tx, id int64, values []string, requestedPrimary *string) ([]string, string, error) {
	current, primary, err := readEmails(ctx, tx, id)
	if err != nil {
		return nil, "", err
	}
	if values == nil {
		values = current
	}
	if requestedPrimary != nil {
		primary = strings.TrimSpace(*requestedPrimary)
		if primary != "" {
			primary, err = NormalizeEmail(primary)
			if err != nil {
				return nil, "", err
			}
			values = append(slices.Clone(values), primary)
		} else if len(values) > 0 {
			return nil, "", ErrPrimaryRequired
		}
	}
	emails, err := normalizedEmails(values)
	if err != nil {
		return nil, "", err
	}
	if len(emails) == 0 {
		primary = ""
	} else if !slices.Contains(emails, primary) {
		// Legacy forms provide one list. Keep the primary until it is removed.
		primary = emails[0]
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO user_emails(user_id,email)
		SELECT $1,address FROM unnest($2::text[]) AS addresses(address)
		WHERE NOT EXISTS (SELECT FROM user_emails WHERE user_id=$1 AND email=address AND deleted_at IS NULL)
		ORDER BY address`, id, emails)
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == "user_emails_live_address" {
			return nil, "", ErrEmailInUse
		}
		return nil, "", err
	}
	_, err = tx.ExecContext(ctx, `UPDATE user_emails SET deleted_at=now()
		WHERE user_id=$1 AND deleted_at IS NULL AND NOT (email=ANY($2::text[]))`, id, emails)
	if err != nil {
		return nil, "", err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE user_emails SET is_primary=false
		WHERE user_id=$1 AND deleted_at IS NULL AND is_primary AND email<>$2`, id, primary); err != nil {
		return nil, "", err
	}
	_, err = tx.ExecContext(ctx, `UPDATE user_emails SET is_primary=true
		WHERE user_id=$1 AND deleted_at IS NULL AND NOT is_primary AND email=$2`, id, primary)
	return emails, primary, err
}

func (s *Store) SetOwnEmails(ctx context.Context, id int64, emails []string) error {
	if emails == nil {
		emails = []string{}
	}
	return s.SetOwnProfile(ctx, id, emails, nil, nil)
}

func (s *Store) SetOwnProfile(ctx context.Context, id int64, emails []string, primary, nickname *string) error {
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
	if emails != nil || primary != nil {
		saved, _, err := replaceEmails(ctx, tx, id, emails, primary)
		if err != nil {
			return err
		}
		audit.ManagementSettings(ctx, fmt.Sprintf("emails=%d", len(saved)))
	}
	if nickname != nil {
		if _, err = tx.ExecContext(ctx, "UPDATE users SET nickname=$2 WHERE id=$1", id, *nickname); err != nil {
			return err
		}
	}
	return audit.CommitManagement(ctx, tx, id, 0, username)
}
