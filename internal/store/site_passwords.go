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

// SitePassword is administrative metadata for a site or a site group.
type SitePassword struct {
	ID          int64      `json:"id"`
	SiteID      int64      `json:"site_id"`
	SiteGroupID int64      `json:"site_group_id,omitempty"`
	Name        string     `json:"name"`
	Enabled     bool       `json:"enabled"`
	ExpiresAt   *time.Time `json:"expires_at"`
	CreatedAt   time.Time  `json:"created_at"`
	Expired     bool       `json:"expired"`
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

func (s *Store) passwordRoot(ctx context.Context) ([]byte, error) {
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
	return root, err
}

func (s *Store) passwordKeys(ctx context.Context, keyID int64) (passwordKeys, error) {
	root, err := s.passwordRoot(ctx)
	if err != nil {
		return passwordKeys{}, err
	}
	return newPasswordKeys(root, keyID)
}

func (k passwordKeys) fingerprint(value string) []byte {
	mac := hmac.New(sha256.New, k.index)
	mac.Write([]byte(value))
	return mac.Sum(nil)
}

// Site IDs use their original key derivation. Group IDs use a separate
// namespace so the same numeric IDs never share keys or lookup hashes.
type passwordOwner struct {
	id    int64
	group bool
}

func (o passwordOwner) keyID() int64 {
	if o.group {
		return -o.id
	}
	return o.id
}

func (o passwordOwner) column() string {
	if o.group {
		return "site_group_id"
	}
	return "site_id"
}

func (o passwordOwner) activeOwnerSQL() string {
	if o.group {
		return "SELECT id FROM site_groups WHERE id=$1 AND deleted_at IS NULL FOR SHARE"
	}
	return "SELECT id FROM sites WHERE id=$1 AND deleted_at IS NULL AND NOT is_control FOR SHARE"
}

func (o passwordOwner) auditSite() int64 {
	if o.group {
		return 0
	}
	return o.id
}

const passwordColumns = "id,COALESCE(site_id,0),COALESCE(site_group_id,0),name,enabled,expires_at,created_at,COALESCE(expires_at<=now(),false)"

func scanPassword(row interface{ Scan(...any) error }) (SitePassword, error) {
	var p SitePassword
	err := row.Scan(&p.ID, &p.SiteID, &p.SiteGroupID, &p.Name, &p.Enabled, &p.ExpiresAt, &p.CreatedAt, &p.Expired)
	return p, err
}

func (s *Store) SitePassword(ctx context.Context, siteID, id int64) (SitePassword, error) {
	return scanPassword(s.DB.QueryRowContext(ctx, "SELECT "+passwordColumns+" FROM site_passwords WHERE site_id=$1 AND id=$2 AND deleted_at IS NULL", siteID, id))
}

func (s *Store) SiteGroupPassword(ctx context.Context, groupID, id int64) (SitePassword, error) {
	return scanPassword(s.DB.QueryRowContext(ctx, "SELECT "+passwordColumns+" FROM site_passwords WHERE site_group_id=$1 AND id=$2 AND deleted_at IS NULL", groupID, id))
}

func (s *Store) SitePasswords(ctx context.Context, siteID int64) ([]SitePassword, error) {
	return s.passwordList(ctx, passwordOwner{id: siteID})
}

func (s *Store) SiteGroupPasswords(ctx context.Context, groupID int64) ([]SitePassword, error) {
	return s.passwordList(ctx, passwordOwner{id: groupID, group: true})
}

func (s *Store) passwordList(ctx context.Context, o passwordOwner) ([]SitePassword, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+passwordColumns+" FROM site_passwords WHERE "+o.column()+"=$1 AND deleted_at IS NULL ORDER BY id", o.id)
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
	return s.createPassword(ctx, passwordOwner{id: siteID}, name, password, expiresAt)
}

func (s *Store) CreateSiteGroupPassword(ctx context.Context, groupID int64, name, password string, expiresAt *time.Time) (SitePassword, error) {
	return s.createPassword(ctx, passwordOwner{id: groupID, group: true}, name, password, expiresAt)
}

func (s *Store) createPassword(ctx context.Context, o passwordOwner, name, password string, expiresAt *time.Time) (SitePassword, error) {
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
	keys, err := s.passwordKeys(ctx, o.keyID())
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
	p, err := scanPassword(tx.QueryRowContext(ctx, `INSERT INTO site_passwords(`+o.column()+`,name,lookup_hash,ciphertext,expires_at)
        SELECT active.id,$2,$3,$4,$5 FROM (`+o.activeOwnerSQL()+`) active
        RETURNING `+passwordColumns, o.id, name, hash, sealed, expiresAt))
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return SitePassword{}, ErrDuplicateSitePassword
	}
	if err != nil {
		return SitePassword{}, err
	}
	audit.ManagementSettings(ctx, o.settings(p.Enabled, p.ExpiresAt))
	return p, audit.CommitManagement(ctx, tx, p.ID, o.auditSite(), p.Name)
}

func (o passwordOwner) settings(enabled bool, expiresAt *time.Time) string {
	expiry := "none"
	if expiresAt != nil {
		expiry = expiresAt.UTC().Format(time.RFC3339Nano)
	}
	value := fmt.Sprintf("enabled=%t expires_at=%s", enabled, expiry)
	if o.group {
		value += fmt.Sprintf(" site_group_id=%d", o.id)
	}
	return value
}

func (s *Store) RevealSitePassword(ctx context.Context, siteID, id int64) (string, error) {
	return s.revealPassword(ctx, passwordOwner{id: siteID}, id, false)
}

func (s *Store) RevealSiteGroupPassword(ctx context.Context, groupID, id int64) (string, error) {
	return s.revealPassword(ctx, passwordOwner{id: groupID, group: true}, id, false)
}

// RevealHistoricalSitePassword is for a successful audit event already verified
// by the caller. Its immutable (site ID, password ID) may refer to archived data.
func (s *Store) RevealHistoricalSitePassword(ctx context.Context, siteID, id int64) (string, error) {
	// A site may have changed groups or left its group since the login.
	// Check the successful historical login rather than the current mapping.
	var groupID int64
	err := s.DB.QueryRowContext(ctx, `SELECT COALESCE(p.site_group_id,0) FROM site_passwords p
		WHERE p.id=$2 AND (p.site_id=$1 OR (p.site_group_id IS NOT NULL AND EXISTS(
		  SELECT FROM audit_events WHERE site_id=$1 AND password_id=$2 AND
		  kind='site_password' AND result='success' AND method='password')))`, siteID, id).Scan(&groupID)
	if err != nil {
		return "", err
	}
	if groupID != 0 {
		return s.revealPassword(ctx, passwordOwner{id: groupID, group: true}, id, true)
	}
	return s.revealPassword(ctx, passwordOwner{id: siteID}, id, true)
}

func (s *Store) revealPassword(ctx context.Context, o passwordOwner, id int64, includeArchived bool) (string, error) {
	var hash, sealed []byte
	err := s.DB.QueryRowContext(ctx, "SELECT lookup_hash,ciphertext FROM site_passwords WHERE "+o.column()+"=$1 AND id=$2 AND (deleted_at IS NULL OR $3)", o.id, id, includeArchived).Scan(&hash, &sealed)
	if err != nil {
		return "", err
	}
	keys, err := s.passwordKeys(ctx, o.keyID())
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
	return s.updatePassword(ctx, passwordOwner{id: siteID}, id, name, enabled, expiresAt)
}

func (s *Store) UpdateSiteGroupPassword(ctx context.Context, groupID, id int64, name string, enabled bool, expiresAt *time.Time) error {
	return s.updatePassword(ctx, passwordOwner{id: groupID, group: true}, id, name, enabled, expiresAt)
}

func (s *Store) updatePassword(ctx context.Context, o passwordOwner, id int64, name string, enabled bool, expiresAt *time.Time) error {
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
        WHERE `+o.column()+`=$1 AND id=$2 AND deleted_at IS NULL RETURNING id`, o.id, id, name, enabled, expiresAt).Scan(&id)
	if err != nil {
		return err
	}
	if !enabled || expiresAt != nil {
		// Tighten existing session lifetimes; extending or reactivating a
		// credential never brings an expired session back to life.
		_, err = tx.ExecContext(ctx, `UPDATE site_sessions SET expires_at=LEAST(expires_at,
            CASE WHEN $2::boolean THEN GREATEST($3::timestamptz,now()) ELSE now() END)
            WHERE site_password_id=$1`, id, enabled, expiresAt)
		if err != nil {
			return err
		}
	}
	audit.ManagementSettings(ctx, o.settings(enabled, expiresAt))
	return audit.CommitManagement(ctx, tx, id, o.auditSite(), name)
}

func (s *Store) DeleteSitePassword(ctx context.Context, siteID, id int64) error {
	return s.deletePassword(ctx, passwordOwner{id: siteID}, id)
}

func (s *Store) DeleteSiteGroupPassword(ctx context.Context, groupID, id int64) error {
	return s.deletePassword(ctx, passwordOwner{id: groupID, group: true}, id)
}

func (s *Store) deletePassword(ctx context.Context, o passwordOwner, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	err = tx.QueryRowContext(ctx, `UPDATE site_passwords SET deleted_at=now(),enabled=false
		WHERE `+o.column()+`=$1 AND id=$2 AND deleted_at IS NULL RETURNING name`, o.id, id).Scan(&name)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM site_sessions WHERE site_password_id=$1", id); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, o.auditSite(), name)
}

// OpenPasswordSession accepts the digest of a fresh random session cookie.
func (s *Store) OpenPasswordSession(ctx context.Context, siteID int64, password, sessionHash string) (int64, error) {
	id, _, err := s.OpenPasswordSessionWithLifetime(ctx, siteID, password, sessionHash)
	return id, err
}

// OpenPasswordSessionWithLifetime returns the Max-Age for the new browser cookie.
// Share-lock both policy rows until insertion to serialize concurrent revocations.
func (s *Store) OpenPasswordSessionWithLifetime(ctx context.Context, siteID int64, password, sessionHash string) (int64, int, error) {
	if password == "" || len(password) > 256 {
		return 0, 0, ErrSitePasswordInvalid
	}
	root, err := s.passwordRoot(ctx)
	if err != nil {
		return 0, 0, err
	}
	keys, err := newPasswordKeys(root, siteID)
	if err != nil {
		return 0, 0, err
	}
	tx, err := s.beginSiteSession(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	var id int64
	var auth, enabled, expired bool
	var expiry *time.Time
	var groupID int64
	var siteAuth, groupAuth bool
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(sg.id,0),
        s.enabled AND s.password_auth AND (sg.id IS NULL OR (sg.policy<>'public' AND s.policy<>'public')),
        s.enabled AND s.policy<>'public' AND COALESCE(sg.policy<>'public' AND sg.password_auth,false)
        FROM sites s `+siteGroupJoin+` WHERE s.id=$1 AND s.deleted_at IS NULL FOR SHARE OF s`, siteID).Scan(&groupID, &siteAuth, &groupAuth)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrSitePasswordInvalid
	}
	if err != nil {
		return 0, 0, err
	}
	var groupHash []byte
	if groupID != 0 {
		groupKeys, err := newPasswordKeys(root, -groupID)
		if err != nil {
			return 0, 0, err
		}
		groupHash = groupKeys.fingerprint(password)
	}
	// A disabled or expired duplicate from one source must not shadow a
	// working grant from the other. Prefer a local match when both work.
	err = tx.QueryRowContext(ctx, `SELECT p.id,CASE WHEN p.site_id IS NOT NULL THEN $5::boolean ELSE $6::boolean END AS auth,p.enabled,
        COALESCE(p.expires_at<=now(),false),p.expires_at
        FROM site_passwords p WHERE p.deleted_at IS NULL AND
          ((p.site_id=$1 AND p.lookup_hash=$2) OR (p.site_group_id=$3 AND p.lookup_hash=$4))
        ORDER BY auth DESC,(p.enabled AND (p.expires_at IS NULL OR p.expires_at>now())) DESC,
          (p.site_id IS NOT NULL) DESC LIMIT 1 FOR SHARE OF p`,
		siteID, keys.fingerprint(password), groupID, groupHash, siteAuth, groupAuth).Scan(&id, &auth, &enabled, &expired, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrSitePasswordInvalid
	}
	if err != nil {
		return 0, 0, err
	}
	switch {
	case !auth:
		return 0, 0, ErrPasswordAuthOff
	case !enabled:
		return 0, 0, ErrSitePasswordDisabled
	case expired:
		return 0, 0, ErrSitePasswordExpired
	}
	// This cleanup also runs on password-only deployments with no OIDC logins.
	if _, err = tx.ExecContext(ctx, PruneSiteSessionsSQL); err != nil {
		return 0, 0, err
	}
	var maxAge int
	err = tx.QueryRowContext(ctx, `INSERT INTO site_sessions(id,site_id,site_password_id,expires_at,cookie_expires_at)
        SELECT $1,$2,$3,LEAST(until_at,$4::timestamptz),until_at
        FROM (SELECT now()+site_minutes*interval '1 minute' AS until_at FROM session_lifetimes WHERE singleton) t
        RETURNING EXTRACT(epoch FROM cookie_expires_at-now())::int`, sessionHash, siteID, id, expiry).Scan(&maxAge)
	if err != nil {
		return 0, 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, err
	}
	return id, maxAge, nil
}

// A site cookie can outlive its independent password. Keep that session's
// reference until the cookie would have expired, so the login page can say why.
const PruneSiteSessionsSQL = `DELETE FROM site_sessions WHERE expires_at <= now()
    AND (site_password_id IS NULL OR COALESCE(cookie_expires_at, expires_at + interval '12 hours') <= now())`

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
	var groupID int64
	var state string
	var expires time.Time
	includeEmail := headers != nil && headers.Enabled && (headers.Data.Enabled || headers.Email.Enabled)
	err := s.DB.QueryRowContext(ctx, `SELECT
        CASE WHEN ss.site_password_id IS NOT NULL THEN 'password' ELSE 'account' END,
        COALESCE(u.username,''), COALESCE(u.id,-1), COALESCE(p.id,0), COALESCE(p.name,''),COALESCE(p.site_group_id,0),
        LEAST(ss.expires_at,cs.expires_at,p.expires_at),
        CASE WHEN $3 THEN COALESCE((SELECT email FROM user_emails WHERE user_id=u.id
            AND deleted_at IS NULL ORDER BY email LIMIT 1),'') ELSE '' END,
        CASE
        WHEN s.deleted_at IS NOT NULL OR NOT s.enabled THEN 'stale'
        WHEN p.deleted_at IS NOT NULL OR u.deleted_at IS NOT NULL THEN 'stale'
        WHEN ss.site_password_id IS NOT NULL AND NOT p.enabled THEN 'disabled'
        WHEN ss.site_password_id IS NOT NULL AND p.expires_at<=now() THEN 'expired'
        WHEN ss.expires_at<=now() THEN 'stale'
        WHEN ss.site_password_id IS NOT NULL THEN CASE WHEN
          (p.site_id=s.id AND s.password_auth AND (sg.id IS NULL OR (sg.policy<>'public' AND s.policy<>'public'))) OR
          (p.site_group_id=sg.id AND sg.password_auth AND sg.policy<>'public' AND s.policy<>'public')
          THEN 'allow' ELSE 'deny' END
        WHEN NOT u.enabled OR cs.expires_at<=now() THEN 'stale'
        WHEN site_account_allowed(s.id,u.id) THEN 'allow'
        ELSE 'deny' END
        FROM site_sessions ss JOIN sites s ON s.id=ss.site_id `+siteGroupJoin+`
        LEFT JOIN site_passwords p ON p.id=ss.site_password_id
        LEFT JOIN control_sessions cs ON cs.id=ss.control_id
        LEFT JOIN users u ON u.id=cs.user_id
        WHERE ss.id=$1 AND ss.site_id=$2`, sessionHash, siteID, includeEmail).
		Scan(&p.Method, &p.Username, &p.UID, &p.PasswordID, &p.PasswordName, &groupID, &expires, &p.Email, &state)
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
			if groupID != 0 {
				p.PasswordValue, err = s.RevealSiteGroupPassword(ctx, groupID, p.PasswordID)
			} else {
				p.PasswordValue, err = s.RevealSitePassword(ctx, siteID, p.PasswordID)
			}
		}
	}
	return state == "allow" && err == nil, p, expires, err
}
