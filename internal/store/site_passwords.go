package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"homelab-gateway/internal/audit"
)

// SitePassword is administrative metadata. Plaintext is returned only by RevealSitePassword.
type SitePassword struct {
	ID        int64      `json:"id"`
	SiteID    int64      `json:"site_id"`
	Name      string     `json:"name"`
	Enabled   bool       `json:"enabled"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	Expired   bool       `json:"expired"`
}

var (
	ErrDuplicateSitePassword = errors.New("此站点已存在相同密码")
	ErrSitePasswordInvalid   = errors.New("站点密码不正确")
	ErrSitePasswordExpired   = errors.New("站点密码已过期")
	ErrSitePasswordDisabled  = errors.New("站点密码已停用")
	ErrPasswordAuthOff       = errors.New("站点未启用独立密码认证")
)

type passwordKeys struct {
	aead  cipher.AEAD
	index []byte
}

func newPasswordKeys(root []byte, siteID int64) (passwordKeys, error) {
	// Independent keys per site and purpose; the same password used at two
	// sites has unrelated fingerprints and cannot be decrypted across sites.
	derive := func(label string) []byte {
		m := hmac.New(sha256.New, root)
		m.Write([]byte("homelab-gateway/site-password/v1/" + label))
		m.Write(binary.BigEndian.AppendUint64(nil, uint64(siteID)))
		return m.Sum(nil)
	}
	block, err := aes.NewCipher(derive("encrypt"))
	if err != nil {
		return passwordKeys{}, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return passwordKeys{}, err
	}
	return passwordKeys{aead: aead, index: derive("lookup")}, nil
}

func (s *Store) passwordKeys(ctx context.Context, siteID int64) (passwordKeys, error) {
	const read = "SELECT secret FROM site_password_keys WHERE singleton"
	var root []byte
	err := s.DB.QueryRowContext(ctx, read).Scan(&root)
	if errors.Is(err, sql.ErrNoRows) {
		var candidate [32]byte
		rand.Read(candidate[:])
		_, err = s.DB.ExecContext(ctx, "INSERT INTO site_password_keys(singleton,secret) VALUES(true,$1) ON CONFLICT DO NOTHING", candidate[:])
		if err == nil {
			err = s.DB.QueryRowContext(ctx, read).Scan(&root)
		}
	}
	if err != nil {
		return passwordKeys{}, err
	}
	return newPasswordKeys(root, siteID)
}

func (k passwordKeys) fingerprint(value string) []byte {
	mac := hmac.New(sha256.New, k.index)
	mac.Write([]byte(value))
	return mac.Sum(nil)
}

const passwordColumns = "id,site_id,name,enabled,expires_at,created_at,COALESCE(expires_at<=now(),false)"

func scanPassword(row interface{ Scan(...any) error }) (SitePassword, error) {
	var p SitePassword
	err := row.Scan(&p.ID, &p.SiteID, &p.Name, &p.Enabled, &p.ExpiresAt, &p.CreatedAt, &p.Expired)
	return p, err
}

func (s *Store) SitePassword(ctx context.Context, siteID, id int64) (SitePassword, error) {
	return scanPassword(s.DB.QueryRowContext(ctx, "SELECT "+passwordColumns+" FROM site_passwords WHERE site_id=$1 AND id=$2 AND deleted_at IS NULL", siteID, id))
}

func (s *Store) SitePasswords(ctx context.Context, siteID int64) ([]SitePassword, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+passwordColumns+" FROM site_passwords WHERE site_id=$1 AND deleted_at IS NULL ORDER BY id", siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := []SitePassword{}
	for rows.Next() {
		p, err := scanPassword(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, p)
	}
	return values, rows.Err()
}

func passwordName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if len(name) > 160 {
		return "", fmt.Errorf("%w: 名称最多 160 字节", ErrBadInput)
	}
	return name, nil
}

func (s *Store) CreateSitePassword(ctx context.Context, siteID int64, name, password string, expiresAt *time.Time) (SitePassword, error) {
	name, err := passwordName(name)
	if err != nil {
		return SitePassword{}, err
	}
	if len(password) > 256 {
		return SitePassword{}, fmt.Errorf("%w: 密码最多 256 字节", ErrBadInput)
	}
	if password == "" {
		var buf [24]byte
		rand.Read(buf[:])
		password = base64.RawURLEncoding.EncodeToString(buf[:])
	}
	keys, err := s.passwordKeys(ctx, siteID)
	if err != nil {
		return SitePassword{}, err
	}
	hash := keys.fingerprint(password)
	sealed := keys.aead.Seal(nil, nil, []byte(password), hash)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return SitePassword{}, err
	}
	defer tx.Rollback()
	p, err := scanPassword(tx.QueryRowContext(ctx, `INSERT INTO site_passwords(site_id,name,lookup_hash,ciphertext,expires_at)
        SELECT active.id,$2,$3,$4,$5 FROM (SELECT id FROM sites WHERE id=$1 AND deleted_at IS NULL FOR SHARE) active
        RETURNING `+passwordColumns, siteID, name, hash, sealed, expiresAt))
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return SitePassword{}, ErrDuplicateSitePassword
	}
	if err != nil {
		return SitePassword{}, err
	}
	audit.ManagementSettings(ctx, passwordSettings(p.Enabled, p.ExpiresAt))
	return p, audit.CommitManagement(ctx, tx, p.ID, siteID, p.Name)
}

func passwordSettings(enabled bool, expiresAt *time.Time) string {
	expiry := "none"
	if expiresAt != nil {
		expiry = expiresAt.UTC().Format(time.RFC3339Nano)
	}
	return fmt.Sprintf("enabled=%t expires_at=%s", enabled, expiry)
}

func (s *Store) RevealSitePassword(ctx context.Context, siteID, id int64) (string, error) {
	return s.revealPassword(ctx, siteID, id, false)
}

// RevealHistoricalSitePassword is for a successful audit event already verified
// by the caller. Its immutable (site ID, password ID) may refer to archived data.
func (s *Store) RevealHistoricalSitePassword(ctx context.Context, siteID, id int64) (string, error) {
	return s.revealPassword(ctx, siteID, id, true)
}

func (s *Store) revealPassword(ctx context.Context, siteID, id int64, includeArchived bool) (string, error) {
	var hash, sealed []byte
	err := s.DB.QueryRowContext(ctx, "SELECT lookup_hash,ciphertext FROM site_passwords WHERE site_id=$1 AND id=$2 AND (deleted_at IS NULL OR $3)", siteID, id, includeArchived).Scan(&hash, &sealed)
	if err != nil {
		return "", err
	}
	keys, err := s.passwordKeys(ctx, siteID)
	if err != nil {
		return "", err
	}
	cleartext, err := keys.aead.Open(nil, nil, sealed, hash)
	if err != nil {
		return "", fmt.Errorf("decrypt site password: %w", err)
	}
	return string(cleartext), nil
}

func (s *Store) UpdateSitePassword(ctx context.Context, siteID, id int64, name string, enabled bool, expiresAt *time.Time) error {
	name, err := passwordName(name)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `UPDATE site_passwords SET name=$3,enabled=$4,expires_at=$5
        WHERE site_id=$1 AND id=$2 AND deleted_at IS NULL RETURNING id`, siteID, id, name, enabled, expiresAt).Scan(&id)
	if err != nil {
		return err
	}
	if !enabled || expiresAt != nil {
		// Tighten existing session lifetimes; extending or reactivating a
		// credential never brings an expired session back to life.
		_, err = tx.ExecContext(ctx, `UPDATE site_sessions SET expires_at=LEAST(expires_at,
            CASE WHEN $3::boolean THEN GREATEST($4::timestamptz,now()) ELSE now() END)
            WHERE site_id=$1 AND site_password_id=$2`, siteID, id, enabled, expiresAt)
		if err != nil {
			return err
		}
	}
	audit.ManagementSettings(ctx, passwordSettings(enabled, expiresAt))
	return audit.CommitManagement(ctx, tx, id, siteID, name)
}

func (s *Store) DeleteSitePassword(ctx context.Context, siteID, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	err = tx.QueryRowContext(ctx, `UPDATE site_passwords SET deleted_at=now(),enabled=false
		WHERE site_id=$1 AND id=$2 AND deleted_at IS NULL RETURNING name`, siteID, id).Scan(&name)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM site_sessions WHERE site_id=$1 AND site_password_id=$2", siteID, id); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, siteID, name)
}

// OpenPasswordSession accepts the digest of a fresh random session cookie.
// Share-lock both policy rows until insertion to serialize concurrent revocations.
func (s *Store) OpenPasswordSession(ctx context.Context, siteID int64, password, sessionHash string) (int64, error) {
	if password == "" || len(password) > 256 {
		return 0, ErrSitePasswordInvalid
	}
	keys, err := s.passwordKeys(ctx, siteID)
	if err != nil {
		return 0, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id int64
	var auth, enabled, expired bool
	var expiry *time.Time
	err = tx.QueryRowContext(ctx, `SELECT p.id,(s.enabled AND s.password_auth),p.enabled,
        COALESCE(p.expires_at<=now(),false),p.expires_at
        FROM sites s JOIN site_passwords p ON p.site_id=s.id
        WHERE s.id=$1 AND s.deleted_at IS NULL AND p.lookup_hash=$2 AND p.deleted_at IS NULL FOR SHARE OF s,p`, siteID, keys.fingerprint(password)).Scan(&id, &auth, &enabled, &expired, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrSitePasswordInvalid
	}
	if err != nil {
		return 0, err
	}
	switch {
	case !auth:
		return 0, ErrPasswordAuthOff
	case !enabled:
		return 0, ErrSitePasswordDisabled
	case expired:
		return 0, ErrSitePasswordExpired
	}
	// This cleanup also runs on password-only deployments with no OIDC logins.
	if _, err = tx.ExecContext(ctx, PruneSiteSessionsSQL); err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO site_sessions(id,site_id,site_password_id,expires_at)
        VALUES($1,$2,$3,LEAST(now()+($4::bigint * interval '1 second'),$5::timestamptz))`, sessionHash, siteID, id, int64(SessionLifetime/time.Second), expiry)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// A site cookie can outlive its independent password. Keep that session's
// reference until the cookie would have expired, so the login page can say why.
const PruneSiteSessionsSQL = `DELETE FROM site_sessions WHERE expires_at <= now()
    AND (site_password_id IS NULL OR expires_at <= now() - interval '12 hours')`

func (s *Store) CheckSiteSession(ctx context.Context, siteID int64, sessionHash string) (allowed bool, username string, method string, err error) {
	allowed, p, err := s.SiteSessionIdentity(ctx, siteID, sessionHash, nil)
	return allowed, p.Username, p.Method, err
}

// SitePrincipal describes a single admission. PasswordValue is only populated
// for a verified password session when its dedicated header is explicitly enabled.
type SitePrincipal struct {
	UID           int64
	Username      string
	Email         string
	Method        string
	PasswordID    int64
	PasswordName  string
	PasswordValue string `json:"-"`
}

func (s *Store) SiteSessionIdentity(ctx context.Context, siteID int64, sessionHash string, headers *IdentityHeaders) (bool, SitePrincipal, error) {
	allowed, principal, _, err := s.SiteSessionValidity(ctx, siteID, sessionHash, headers)
	return allowed, principal, err
}

// SiteSessionValidity also returns the first expiry relevant to an admission,
// so a remote gateway can enforce natural expiry without waiting for a revocation.
func (s *Store) SiteSessionValidity(ctx context.Context, siteID int64, sessionHash string, headers *IdentityHeaders) (bool, SitePrincipal, time.Time, error) {
	var p SitePrincipal
	var state string
	var expires time.Time
	includeEmail := headers != nil && headers.Enabled && (headers.Data.Enabled || headers.Email.Enabled)
	err := s.DB.QueryRowContext(ctx, `SELECT
        CASE WHEN ss.site_password_id IS NOT NULL THEN 'password' ELSE 'account' END,
        COALESCE(u.username,''), COALESCE(u.id,-1), COALESCE(p.id,0), COALESCE(p.name,''),
        LEAST(ss.expires_at,cs.expires_at,p.expires_at),
        CASE WHEN $3 THEN COALESCE((SELECT email FROM user_emails WHERE user_id=u.id
            AND deleted_at IS NULL ORDER BY email LIMIT 1),'') ELSE '' END,
        CASE
        WHEN s.deleted_at IS NOT NULL OR NOT s.enabled THEN 'stale'
        WHEN p.deleted_at IS NOT NULL OR u.deleted_at IS NOT NULL THEN 'stale'
        WHEN ss.site_password_id IS NOT NULL AND NOT p.enabled THEN 'disabled'
        WHEN ss.site_password_id IS NOT NULL AND p.expires_at<=now() THEN 'expired'
        WHEN ss.expires_at<=now() THEN 'stale'
        WHEN ss.site_password_id IS NOT NULL THEN CASE WHEN s.password_auth THEN 'allow' ELSE 'deny' END
        WHEN NOT u.enabled OR cs.expires_at<=now() THEN 'stale'
        WHEN s.user_auth AND (s.policy IN ('public','authenticated') OR EXISTS
            (SELECT FROM site_grants a WHERE a.site_id=s.id AND a.user_id=u.id AND a.deleted_at IS NULL)) THEN 'allow'
        ELSE 'deny' END
        FROM site_sessions ss JOIN sites s ON s.id=ss.site_id
        LEFT JOIN site_passwords p ON p.id=ss.site_password_id
        LEFT JOIN control_sessions cs ON cs.id=ss.control_id
        LEFT JOIN users u ON u.id=cs.user_id
        WHERE ss.id=$1 AND ss.site_id=$2`, sessionHash, siteID, includeEmail).
		Scan(&p.Method, &p.Username, &p.UID, &p.PasswordID, &p.PasswordName, &expires, &p.Email, &state)
	if err != nil {
		return false, SitePrincipal{}, time.Time{}, err
	}
	switch state {
	case "disabled":
		err = ErrSitePasswordDisabled
	case "expired":
		err = ErrSitePasswordExpired
	case "stale":
		err = sql.ErrNoRows
	case "allow":
		if p.Method == "password" && headers != nil && headers.Enabled && headers.Password.Enabled {
			p.PasswordValue, err = s.RevealSitePassword(ctx, siteID, p.PasswordID)
		}
	}
	return state == "allow" && err == nil, p, expires, err
}
