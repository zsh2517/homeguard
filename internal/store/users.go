package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"golang.org/x/crypto/bcrypt"
	"homelab-gateway/internal/audit"
)

type Store struct {
	DB    *sql.DB
	proxy proxyCache
}

type User struct {
	ID       int64    `json:"id"`
	Username string   `json:"username"`
	Role     string   `json:"role"`
	Enabled  bool     `json:"enabled"`
	Emails   []string `json:"emails,omitempty"`
}

const ControlCookie = "gw_control"
const SessionLifetime = 12 * time.Hour

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$`)
var ErrBadInput = errors.New("invalid request")
var ErrLastAdmin = errors.New("at least one enabled administrator is required")
var ErrCredentials = errors.New("invalid username or password")

func HashPassword(password string) (string, error) {
	// bcrypt accepts at most 72 bytes.
	if len(password) < 8 || len(password) > 72 {
		return "", errors.New("password must be between 8 and 72 bytes")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(hash), err
}

func ValidUser(u User) bool {
	return usernamePattern.MatchString(u.Username) && (u.Role == "admin" || u.Role == "user")
}

func (s *Store) BootstrapAdmin(ctx context.Context, username, password string) error {
	if !usernamePattern.MatchString(username) {
		return ErrBadInput
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(78291437)"); err != nil {
		return err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO users(username,password_hash,role,enabled)
        SELECT $1,$2,'admin',true WHERE NOT EXISTS (SELECT FROM users) RETURNING id`, username, hash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return audit.CommitManagement(audit.BootstrapContext(ctx), tx, id, 0, username)
}

func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT u.id,u.username,u.role,u.enabled,"+emailListSQL+" FROM users u WHERE u.deleted_at IS NULL ORDER BY u.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []User{}
	for rows.Next() {
		var u User
		var rawEmails []byte
		if err = rows.Scan(&u.ID, &u.Username, &u.Role, &u.Enabled, &rawEmails); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(rawEmails, &u.Emails); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// SaveUser serializes role changes so concurrent demotions cannot remove the last administrator.
func (s *Store) SaveUser(ctx context.Context, u User, newHash string) (User, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(78291437)"); err != nil {
		return User{}, err
	}
	if u.ID == 0 {
		err = tx.QueryRowContext(ctx, `INSERT INTO users(username,role,enabled,password_hash)
            VALUES($1,$2,$3,$4) RETURNING id`, u.Username, u.Role, u.Enabled, newHash).Scan(&u.ID)
	} else {
		err = tx.QueryRowContext(ctx, `UPDATE users SET username=$2,role=$3,enabled=$4,
            password_hash=COALESCE(NULLIF($5,''),password_hash) WHERE id=$1 AND deleted_at IS NULL RETURNING id`, u.ID, u.Username, u.Role, u.Enabled, newHash).Scan(&u.ID)
	}
	if err != nil {
		return User{}, err
	}
	if err := requireEnabledAdmin(ctx, tx); err != nil {
		return User{}, err
	}
	if !u.Enabled || newHash != "" {
		if _, err = tx.ExecContext(ctx, "DELETE FROM control_sessions WHERE user_id=$1", u.ID); err != nil {
			return User{}, err
		}
	}
	summary := fmt.Sprintf("role=%s enabled=%t password_set=%t", u.Role, u.Enabled, newHash != "")
	if u.Emails != nil {
		u.Emails, err = replaceEmails(ctx, tx, u.ID, u.Emails)
		summary += fmt.Sprintf(" emails=%d", len(u.Emails))
	} else {
		// Existing API clients may update a user without sending emails.
		u.Emails, err = readEmails(ctx, tx, u.ID)
	}
	if err != nil {
		return User{}, err
	}
	audit.ManagementSettings(ctx, summary)
	return u, audit.CommitManagement(ctx, tx, u.ID, 0, u.Username)
}

func requireEnabledAdmin(ctx context.Context, tx *sql.Tx) error {
	var haveAdmin bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM users WHERE deleted_at IS NULL AND enabled AND role='admin')").Scan(&haveAdmin); err != nil {
		return err
	}
	if !haveAdmin {
		return ErrLastAdmin
	}
	return nil
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Use the same lock as SaveUser so a concurrent demotion and deletion
	// cannot both remove the last enabled administrator.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(78291437)"); err != nil {
		return err
	}
	var username string
	if err := tx.QueryRowContext(ctx, "UPDATE users SET deleted_at=now(),enabled=false WHERE id=$1 AND deleted_at IS NULL RETURNING username", id).Scan(&username); err != nil {
		return err
	}
	if err := requireEnabledAdmin(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE site_grants SET deleted_at=now() WHERE user_id=$1 AND deleted_at IS NULL", id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE user_emails SET deleted_at=now() WHERE user_id=$1 AND deleted_at IS NULL", id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM control_sessions WHERE user_id=$1", id); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, 0, username)
}

func sessionID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Store) Login(ctx context.Context, username, password string) (User, string, error) {
	var u User
	var hash string
	err := s.DB.QueryRowContext(ctx, "SELECT id,username,role,enabled,password_hash FROM users WHERE username=$1 AND deleted_at IS NULL AND enabled", username).Scan(&u.ID, &u.Username, &u.Role, &u.Enabled, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, "", ErrCredentials
	}
	if err != nil {
		return User{}, "", err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return User{}, "", ErrCredentials
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, "", err
	}
	defer tx.Rollback()
	// Lock the account through insertion; a concurrent disable or password reset
	// then either cancels this login or deletes its newly created session.
	err = tx.QueryRowContext(ctx, "SELECT role FROM users WHERE id=$1 AND deleted_at IS NULL AND enabled AND password_hash=$2 FOR SHARE", u.ID, hash).Scan(&u.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, "", ErrCredentials
	}
	if err != nil {
		return User{}, "", err
	}
	raw, err := IssueControlSession(ctx, tx, u.ID)
	if err != nil {
		return User{}, "", err
	}
	return u, raw, tx.Commit()
}

// IssueControlSession is called after the login method has authenticated and
// locked the enabled account in this transaction. Only the token hash is stored.
func IssueControlSession(ctx context.Context, tx *sql.Tx, userID int64) (string, error) {
	var token [32]byte
	rand.Read(token[:])
	raw := base64.RawURLEncoding.EncodeToString(token[:])
	if _, err := tx.ExecContext(ctx, "DELETE FROM control_sessions WHERE expires_at <= now()"); err != nil {
		return "", err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO control_sessions(id,user_id,expires_at) VALUES($1,$2,$3)", sessionID(raw), userID, time.Now().Add(SessionLifetime))
	return raw, err
}

func (s *Store) ControlSession(ctx context.Context, r *http.Request) (User, string, error) {
	cookie, err := r.Cookie(ControlCookie)
	if err != nil || len(cookie.Value) != 43 {
		return User{}, "", sql.ErrNoRows
	}
	id := sessionID(cookie.Value)
	var u User
	err = s.DB.QueryRowContext(ctx, `SELECT u.id,u.username,u.role,u.enabled FROM users u JOIN control_sessions c ON u.id=c.user_id
        WHERE c.id=$1 AND c.expires_at>now() AND u.deleted_at IS NULL AND u.enabled`, id).Scan(&u.ID, &u.Username, &u.Role, &u.Enabled)
	return u, id, err
}
