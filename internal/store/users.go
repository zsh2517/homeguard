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
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/audit"
)

type Store struct {
	DB           *sql.DB
	Certificates *CertificateStore
	proxy        proxyCache
}

type User struct {
	ID           int64    `json:"id"`
	Username     string   `json:"username"`
	Nickname     string   `json:"nickname"`
	PrimaryEmail string   `json:"primary_email"`
	Role         string   `json:"role"`
	Enabled      bool     `json:"enabled"`
	Emails       []string `json:"emails,omitempty"`
	UserGroupIDs []int64  `json:"user_group_ids"`
}

// Only administrator account editors and /api/users receive this projection.
// Keep private notes out of the profile shared by login and session handlers.
type ManagedUser struct {
	User
	AdminNote string `json:"admin_note"`
}

const ControlCookie = "gw_control"

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$`)
var ErrBadInput = errors.New("invalid request")
var ErrImmutableUsername = errors.New("username cannot be changed")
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
	if err = lockMemberships(ctx, tx); err != nil {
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

const userGroupIDsSQL = `(SELECT COALESCE(json_agg(user_group_id ORDER BY user_group_id),'[]')
 FROM user_group_members WHERE user_id=u.id)`
const profileColumns = "u.id,u.username,u.nickname,u.role,u.enabled," + primaryEmailSQL + "," + emailListSQL + "," + userGroupIDsSQL

func scanProfile(row rowScanner, extra ...any) (User, error) {
	var u User
	var raw, groups []byte
	fields := []any{&u.ID, &u.Username, &u.Nickname, &u.Role, &u.Enabled, &u.PrimaryEmail, &raw, &groups}
	err := row.Scan(append(fields, extra...)...)
	if err == nil {
		err = json.Unmarshal(raw, &u.Emails)
	}
	if err == nil {
		err = json.Unmarshal(groups, &u.UserGroupIDs)
	}
	return u, err
}

func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	return scanProfile(s.DB.QueryRowContext(ctx, "SELECT "+profileColumns+" FROM users u WHERE u.id=$1 AND u.deleted_at IS NULL", id))
}

const managedUserColumns = profileColumns + ",u.admin_note"

func scanManagedUser(row rowScanner) (ManagedUser, error) {
	var note string
	u, err := scanProfile(row, &note)
	return ManagedUser{User: u, AdminNote: note}, err
}

func (s *Store) ManagedUserByID(ctx context.Context, id int64) (ManagedUser, error) {
	return scanManagedUser(s.DB.QueryRowContext(ctx, "SELECT "+managedUserColumns+" FROM users u WHERE u.id=$1 AND u.deleted_at IS NULL", id))
}

func (s *Store) ManagedUsers(ctx context.Context) ([]ManagedUser, error) {
	return listUsers(ctx, s.DB, managedUserColumns, scanManagedUser)
}

func (s *Store) Users(ctx context.Context) ([]User, error) {
	return listUsers(ctx, s.DB, profileColumns, func(row rowScanner) (User, error) { return scanProfile(row) })
}

func listUsers[T any](ctx context.Context, db *sql.DB, columns string, scan func(rowScanner) (T, error)) ([]T, error) {
	rows, err := db.QueryContext(ctx, "SELECT "+columns+" FROM users u WHERE u.deleted_at IS NULL ORDER BY u.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []T{}
	for rows.Next() {
		u, err := scan(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *Store) SaveUser(ctx context.Context, u User, newHash string) (User, error) {
	var nickname, primary *string
	if u.Nickname != "" {
		nickname = &u.Nickname
	}
	if u.PrimaryEmail != "" {
		primary = &u.PrimaryEmail
	}
	return s.SaveUserProfile(ctx, u, newHash, nickname, primary)
}

func (s *Store) SaveUserProfile(ctx context.Context, u User, newHash string, nickname, primary *string) (User, error) {
	saved, err := s.SaveManagedUser(ctx, u, newHash, nickname, primary, nil)
	return saved.User, err
}

// Omitted fields from existing API clients preserve profile information and notes.
func (s *Store) SaveManagedUser(ctx context.Context, u User, newHash string, nickname, primary, adminNote *string) (ManagedUser, error) {
	if adminNote != nil {
		note := strings.TrimSpace(strings.ReplaceAll(*adminNote, "\r\n", "\n"))
		if !utf8.ValidString(note) || strings.ContainsRune(note, 0) || utf8.RuneCountInString(note) > 500 {
			return ManagedUser{}, fmt.Errorf("%w: 备注须为有效文本且不超过 500 个字符", ErrBadInput)
		}
		adminNote = &note
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return ManagedUser{}, err
	}
	defer tx.Rollback()
	if err = lockMemberships(ctx, tx); err != nil {
		return ManagedUser{}, err
	}
	var savedNote string
	if u.ID == 0 {
		err = tx.QueryRowContext(ctx, `INSERT INTO users(username,role,enabled,password_hash,nickname,admin_note)
            VALUES($1,$2,$3,$4,COALESCE($5,''),COALESCE($6,'')) RETURNING id,nickname,admin_note`,
			u.Username, u.Role, u.Enabled, newHash, nickname, adminNote).Scan(&u.ID, &u.Nickname, &savedNote)
	} else {
		var username string
		err = tx.QueryRowContext(ctx, `UPDATE users SET role=$2,enabled=$3,nickname=COALESCE($4,nickname),
            password_hash=COALESCE(NULLIF($5,''),password_hash),admin_note=COALESCE($6,admin_note)
            WHERE id=$1 AND deleted_at IS NULL RETURNING username,nickname,admin_note`,
			u.ID, u.Role, u.Enabled, nickname, newHash, adminNote).Scan(&username, &u.Nickname, &savedNote)
		if err == nil && username != u.Username {
			return ManagedUser{}, ErrImmutableUsername
		}
	}
	if err != nil {
		return ManagedUser{}, err
	}
	if err := requireEnabledAdmin(ctx, tx); err != nil {
		return ManagedUser{}, err
	}
	if !u.Enabled || newHash != "" {
		if _, err = tx.ExecContext(ctx, "DELETE FROM control_sessions WHERE user_id=$1", u.ID); err != nil {
			return ManagedUser{}, err
		}
	}
	if err = membersByUser.replace(ctx, tx, u.ID, u.UserGroupIDs); err != nil {
		return ManagedUser{}, err
	}
	if u.UserGroupIDs == nil {
		var groups []byte
		if err = tx.QueryRowContext(ctx, "SELECT "+userGroupIDsSQL+" FROM users u WHERE id=$1", u.ID).Scan(&groups); err != nil {
			return ManagedUser{}, err
		}
		if err = json.Unmarshal(groups, &u.UserGroupIDs); err != nil {
			return ManagedUser{}, err
		}
	}
	summary := fmt.Sprintf("role=%s enabled=%t password_set=%t user_group_ids=%v", u.Role, u.Enabled, newHash != "", u.UserGroupIDs)
	if u.Emails != nil || primary != nil {
		u.Emails, u.PrimaryEmail, err = replaceEmails(ctx, tx, u.ID, u.Emails, primary)
		summary += fmt.Sprintf(" emails=%d", len(u.Emails))
	} else {
		// Existing API clients may update a user without sending emails.
		u.Emails, u.PrimaryEmail, err = readEmails(ctx, tx, u.ID)
	}
	if err != nil {
		return ManagedUser{}, err
	}
	audit.ManagementSettings(ctx, summary)
	return ManagedUser{User: u, AdminNote: savedNote}, audit.CommitManagement(ctx, tx, u.ID, 0, u.Username)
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
	if err := lockMemberships(ctx, tx); err != nil {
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
	for _, q := range []string{"DELETE FROM user_group_members WHERE user_id=$1", "DELETE FROM site_group_users WHERE user_id=$1"} {
		if _, err = tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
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
	u, session, err := s.loginSession(ctx, username, password)
	return u, session.Token, err
}

func (s *Store) loginSession(ctx context.Context, username, password string) (User, IssuedSession, error) {
	var u User
	var hash string
	err := s.DB.QueryRowContext(ctx, "SELECT id,username,role,enabled,password_hash FROM users WHERE username=$1 AND deleted_at IS NULL AND enabled", username).Scan(&u.ID, &u.Username, &u.Role, &u.Enabled, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, IssuedSession{}, ErrCredentials
	}
	if err != nil {
		return User{}, IssuedSession{}, err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return User{}, IssuedSession{}, ErrCredentials
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, IssuedSession{}, err
	}
	defer tx.Rollback()
	// Lock the account through insertion; a concurrent disable or password reset
	// then either cancels this login or deletes its newly created session.
	u, err = scanProfile(tx.QueryRowContext(ctx, "SELECT "+profileColumns+" FROM users u WHERE u.id=$1 AND u.deleted_at IS NULL AND u.enabled AND u.password_hash=$2 FOR SHARE OF u", u.ID, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, IssuedSession{}, ErrCredentials
	}
	if err != nil {
		return User{}, IssuedSession{}, err
	}
	session, err := IssueControlSession(ctx, tx, u.ID)
	if err != nil {
		return User{}, IssuedSession{}, err
	}
	return u, session, tx.Commit()
}

// IssuedSession carries the browser token and its Max-Age from the same
// database statement. These values are never returned in a user profile.
type IssuedSession struct {
	Token  string
	MaxAge int
}

// IssueControlSession is called after the login method has authenticated and
// locked the enabled account in this transaction. Only the token hash is stored.
func IssueControlSession(ctx context.Context, tx *sql.Tx, userID int64) (IssuedSession, error) {
	var token [32]byte
	rand.Read(token[:])
	raw := base64.RawURLEncoding.EncodeToString(token[:])
	if _, err := tx.ExecContext(ctx, "DELETE FROM control_sessions WHERE expires_at <= now()"); err != nil {
		return IssuedSession{}, err
	}
	var maxAge int
	err := tx.QueryRowContext(ctx, `INSERT INTO control_sessions(id,user_id,expires_at)
		SELECT $1,$2,now()+control_minutes*interval '1 minute' FROM session_lifetimes WHERE singleton
		RETURNING EXTRACT(epoch FROM expires_at-now())::int`, sessionID(raw), userID).Scan(&maxAge)
	if err != nil {
		return IssuedSession{}, err
	}
	return IssuedSession{Token: raw, MaxAge: maxAge}, nil
}

func (s *Store) ControlSession(ctx context.Context, r *http.Request) (User, string, error) {
	cookie, err := r.Cookie(ControlCookie)
	if err != nil || len(cookie.Value) != 43 {
		return User{}, "", sql.ErrNoRows
	}
	id := sessionID(cookie.Value)
	u, err := scanProfile(s.DB.QueryRowContext(ctx, "SELECT "+profileColumns+` FROM users u JOIN control_sessions c ON u.id=c.user_id
        WHERE c.id=$1 AND c.expires_at>now() AND u.deleted_at IS NULL AND u.enabled`, id))
	if err != nil {
		return User{}, "", err
	}
	if entry := accesslog.Current(r); entry != nil {
		entry.Username = u.Username
	}
	return u, id, nil
}
