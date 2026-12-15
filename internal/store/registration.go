package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"homelab-gateway/internal/audit"
)

var (
	ErrRegistrationClosed   = errors.New("当前仅接受邀请码注册。")
	ErrRegistrationDomain   = errors.New("请输入允许注册的邮箱域名下的地址。")
	ErrRegistrationPolicy   = errors.New("请选择有效的注册方式，邮箱域名每行一个。")
	ErrInvalidInvite        = errors.New("邀请码无效、已使用、已停用或已过期。")
	ErrInviteUnavailable    = errors.New("已使用或已停用的邀请码无法修改。")
	ErrInviteNotRecoverable = errors.New("此邀请码仅保存了摘要，无法查看原码。")
	ErrInviteExpiry         = errors.New("到期时间须晚于当前时间。")
	ErrRegistrationName     = errors.New("用户名已被使用。")
	ErrRegistrationInput    = errors.New("请输入有效的用户名和 8 至 72 字节的密码。")
)

type RegistrationPolicy struct {
	Mode    string
	Domains []string
}

var domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ParseRegistrationPolicy(mode, domains string) (RegistrationPolicy, error) {
	p := RegistrationPolicy{Mode: mode, Domains: []string{}}
	if mode != "domains" && mode != "closed" && mode != "open" {
		return p, ErrRegistrationPolicy
	}
	for _, entry := range strings.Fields(domains) {
		domain := strings.TrimPrefix(strings.ToLower(entry), "@")
		if len(domain) > 253 {
			return p, ErrRegistrationPolicy
		}
		for _, label := range strings.Split(domain, ".") {
			if !domainLabel.MatchString(label) {
				return p, ErrRegistrationPolicy
			}
		}
		p.Domains = append(p.Domains, domain)
	}
	slices.Sort(p.Domains)
	p.Domains = slices.Compact(p.Domains)
	if mode == "domains" && len(p.Domains) == 0 {
		return p, ErrRegistrationPolicy
	}
	return p, nil
}

func (s *Store) RegistrationPolicy(ctx context.Context) (RegistrationPolicy, error) {
	var mode, lines string
	err := s.DB.QueryRowContext(ctx, "SELECT mode,array_to_string(domains, E'\\n') FROM registration_policy WHERE singleton").Scan(&mode, &lines)
	return RegistrationPolicy{Mode: mode, Domains: strings.Fields(lines)}, err
}

func (s *Store) SetRegistrationPolicy(ctx context.Context, p RegistrationPolicy) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "UPDATE registration_policy SET mode=$1,domains=$2 WHERE singleton", p.Mode, p.Domains)
	if err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("mode=%s domains=%s", p.Mode, strings.Join(p.Domains, ",")))
	return audit.CommitManagement(ctx, tx, 0, 0, "注册与登录")
}

type RegistrationInvite struct {
	ID                      int64
	CreatedAt, ExpiresAt    time.Time
	Disabled, Used, Expired bool
	CanReveal               bool
	Username                string
}

func (s *Store) Invitations(ctx context.Context) ([]RegistrationInvite, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT i.id,i.created_at,i.expires_at,i.disabled_at IS NOT NULL,i.used_at IS NOT NULL,
		i.expires_at<=clock_timestamp(),i.token_cipher IS NOT NULL,coalesce(u.username,'') FROM registration_invites i LEFT JOIN users u ON u.id=i.used_by ORDER BY i.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var invites []RegistrationInvite
	for rows.Next() {
		var v RegistrationInvite
		if err := rows.Scan(&v.ID, &v.CreatedAt, &v.ExpiresAt, &v.Disabled, &v.Used, &v.Expired, &v.CanReveal, &v.Username); err != nil {
			return nil, err
		}
		invites = append(invites, v)
	}
	return invites, rows.Err()
}

func (s *Store) CreateInvitation(ctx context.Context, expiry *time.Time) (string, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	code := rand.Text()
	hash := sessionID(code)
	sealed, err := SealSetting(ctx, tx, invitationPurpose(hash), code)
	if err != nil {
		return "", err
	}
	var id int64
	var until time.Time
	err = tx.QueryRowContext(ctx, `INSERT INTO registration_invites(token_hash,expires_at,token_cipher)
		SELECT $1,COALESCE($2::timestamptz,clock_timestamp()+interval '7 days'),$3
		WHERE $2::timestamptz IS NULL OR $2>clock_timestamp() RETURNING id,expires_at`, hash, expiry, sealed).Scan(&id, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrInviteExpiry
	}
	if err != nil {
		return "", err
	}
	audit.ManagementSettings(ctx, "expires_at="+until.UTC().Format(time.RFC3339))
	return code, audit.CommitManagement(ctx, tx, id, 0, "邀请码")
}

// Bind each encrypted value to the hash used to redeem that invitation.
func invitationPurpose(hash string) string { return "registration-invite/" + hash }

func (s *Store) RevealInvitation(ctx context.Context, id int64) (string, error) {
	var hash string
	var sealed []byte
	if err := s.DB.QueryRowContext(ctx, "SELECT token_hash,token_cipher FROM registration_invites WHERE id=$1", id).Scan(&hash, &sealed); err != nil {
		return "", err
	}
	if len(sealed) == 0 {
		return "", ErrInviteNotRecoverable
	}
	return OpenSetting(ctx, s.DB, invitationPurpose(hash), sealed)
}

func (s *Store) UpdateInvitation(ctx context.Context, id int64, expiry *time.Time) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var inactive bool
	err = tx.QueryRowContext(ctx, `SELECT used_at IS NOT NULL OR disabled_at IS NOT NULL FROM registration_invites WHERE id=$1 FOR UPDATE`, id).Scan(&inactive)
	if err != nil {
		return err
	}
	if inactive {
		return ErrInviteUnavailable
	}
	if expiry == nil {
		_, err = tx.ExecContext(ctx, `UPDATE registration_invites SET disabled_at=clock_timestamp() WHERE id=$1`, id)
	} else {
		err = tx.QueryRowContext(ctx, `UPDATE registration_invites SET expires_at=$2 WHERE id=$1 AND $2>clock_timestamp() RETURNING id`, id, expiry).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInviteExpiry
		}
		audit.ManagementSettings(ctx, "expires_at="+expiry.UTC().Format(time.RFC3339))
	}
	if err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, 0, "邀请码")
}

// A registration, the associated email and consumption of an invite commit as
// one unit. Locking the policy/invite serializes submissions against changes
// by the administrator. An invalid supplied code never falls back to open mode.
func (s *Store) Register(ctx context.Context, username, nickname, password, email, invite string) (int64, error) {
	if !ValidUser(User{Username: username, Role: "user"}) || len(password) < 8 || len(password) > 72 {
		return 0, ErrRegistrationInput
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if email != "" {
		email, err = NormalizeEmail(email)
		if err != nil {
			return 0, err
		}
	}
	var inviteID int64
	if invite != "" {
		err = tx.QueryRowContext(ctx, `SELECT id FROM registration_invites WHERE token_hash=$1 AND used_at IS NULL
			AND disabled_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE`, sessionID(invite)).Scan(&inviteID)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrInvalidInvite
		}
		if err != nil {
			return 0, err
		}
	} else {
		var mode string
		var domainAllowed bool
		domain := ""
		if i := strings.LastIndexByte(email, '@'); i >= 0 {
			domain = email[i+1:]
		}
		err = tx.QueryRowContext(ctx, `SELECT mode,$1=ANY(domains) FROM registration_policy WHERE singleton FOR SHARE`, domain).Scan(&mode, &domainAllowed)
		if err != nil {
			return 0, err
		}
		if mode == "closed" {
			return 0, ErrRegistrationClosed
		}
		if mode == "domains" && !domainAllowed {
			return 0, ErrRegistrationDomain
		}
	}
	hash, err := HashPassword(password)
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO users(username,nickname,password_hash,role,enabled) VALUES($1,$2,$3,'user',true) RETURNING id`, username, nickname, hash).Scan(&id)
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			return 0, ErrRegistrationName
		}
		return 0, err
	}
	if email != "" {
		if _, _, err = replaceEmails(ctx, tx, id, []string{email}, &email); err != nil {
			return 0, err
		}
	}
	if inviteID != 0 {
		err = tx.QueryRowContext(ctx, `UPDATE registration_invites SET used_by=$2,used_at=clock_timestamp()
			WHERE id=$1 AND expires_at>clock_timestamp() RETURNING id`, inviteID, id).Scan(&inviteID)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrInvalidInvite
		}
		if err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}
