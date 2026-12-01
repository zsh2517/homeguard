package turnstile

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

type Action string

const (
	Login         Action = "login"
	Registration  Action = "registration"
	SitePassword  Action = "site_password"
	secretPurpose        = "turnstile.secret"
)

type Settings struct {
	SiteKey                                      string
	HasSecret, Login, Registration, SitePassword bool
}

func (s Settings) active(action Action) bool {
	switch action {
	case Login:
		return s.Login
	case Registration:
		return s.Registration
	case SitePassword:
		return s.SitePassword
	}
	return false
}

func Load(ctx context.Context, db *sql.DB) (Settings, error) {
	var s Settings
	if db == nil { // An unconfigured console renderer has no widget.
		return s, nil
	}
	err := db.QueryRowContext(ctx, `SELECT site_key,encrypted_secret IS NOT NULL,login,registration,site_password
		FROM turnstile_settings WHERE singleton`).Scan(&s.SiteKey, &s.HasSecret, &s.Login, &s.Registration, &s.SitePassword)
	return s, err
}

func (s Settings) Widget(action Action, values map[string]any) {
	if s.active(action) {
		values["turnstile_key"] = s.SiteKey
		values["turnstile_action"] = string(action)
	}
}

var ErrSettings = errors.New("请输入有效的 Site Key 和 Secret Key 后再启用验证。")
var keyFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

func Save(ctx context.Context, db *sql.DB, s Settings, secret string) error {
	s.SiteKey, secret = strings.TrimSpace(s.SiteKey), strings.TrimSpace(secret)
	if s.SiteKey != "" && !keyFormat.MatchString(s.SiteKey) || secret != "" && !keyFormat.MatchString(secret) {
		return ErrSettings
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var sealed []byte
	if err = tx.QueryRowContext(ctx, "SELECT encrypted_secret FROM turnstile_settings WHERE singleton FOR UPDATE").Scan(&sealed); err != nil {
		return err
	}
	if secret != "" {
		sealed, err = store.SealSetting(ctx, tx, secretPurpose, secret)
		if err != nil {
			return err
		}
	} else if s.SiteKey == "" {
		sealed = nil
	}
	if (s.Login || s.Registration || s.SitePassword) && (s.SiteKey == "" || len(sealed) == 0) || (s.SiteKey == "" && len(sealed) > 0) {
		return ErrSettings
	}
	_, err = tx.ExecContext(ctx, `UPDATE turnstile_settings SET site_key=$1,encrypted_secret=$2,login=$3,registration=$4,site_password=$5 WHERE singleton`, s.SiteKey, sealed, s.Login, s.Registration, s.SitePassword)
	if err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("registration=%t login=%t site_password=%t", s.Registration, s.Login, s.SitePassword))
	return audit.CommitManagement(ctx, tx, 0, 0, "验证码")
}
