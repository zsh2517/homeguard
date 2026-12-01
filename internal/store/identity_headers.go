package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

type IdentityHeader struct {
	Enabled bool   `json:"enabled"`
	Name    string `json:"name"`
}

type IdentityHeaders struct {
	Enabled      bool           `json:"enabled"`
	UID          IdentityHeader `json:"uid"`
	Username     IdentityHeader `json:"username"`
	Email        IdentityHeader `json:"email"`
	PasswordID   IdentityHeader `json:"password_id"`
	PasswordName IdentityHeader `json:"password_name"`
	Password     IdentityHeader `json:"password"`
	Data         IdentityHeader `json:"data"`
	HasKey       bool           `json:"has_key,omitempty"`
}

func DefaultIdentityHeaders() IdentityHeaders {
	return IdentityHeaders{
		UID: IdentityHeader{Name: "X-HOMEGUARD-UID"}, Username: IdentityHeader{Name: "X-HOMEGUARD-USERNAME"},
		Email: IdentityHeader{Name: "X-HOMEGUARD-EMAIL"}, PasswordID: IdentityHeader{Name: "X-HOMEGUARD-PASSWORD-ID"},
		PasswordName: IdentityHeader{Name: "X-HOMEGUARD-PASSWORD-NAME"}, Password: IdentityHeader{Name: "X-HOMEGUARD-PASSWORD"},
		Data: IdentityHeader{Name: "X-HOMEGUARD-DATA"},
	}
}

func (h *IdentityHeaders) fields() [7]*IdentityHeader {
	return [7]*IdentityHeader{&h.UID, &h.Username, &h.Email, &h.PasswordID, &h.PasswordName, &h.Password, &h.Data}
}

var identityHeaderName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{0,126}$`)

func reservedIdentityHeader(name string) bool {
	switch name {
	case "host", "connection", "keep-alive", "trailer", "te", "upgrade", "http2-settings",
		"authorization", "cookie", "set-cookie", "www-authenticate", "forwarded", "via", "x-real-ip", "true-client-ip",
		"accept", "expect", "range", "max-forwards", "origin", "referer", "user-agent", "cache-control",
		"pragma", "date", "digest", "x-original-url", "x-rewrite-url", "x-http-method", "x-http-method-override", "x-method-override":
		return true
	}
	for _, prefix := range []string{"proxy-", "content-", "transfer-", "sec-", "accept-", "if-", "access-control-", "x-forwarded-", "x-envoy-", "x-accel-", "cf-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func (h *IdentityHeaders) normalize() error {
	defaults := DefaultIdentityHeaders()
	names := defaults.fields()
	// Reserve every built-in name for its field, including after a rename.
	seen := make(map[string]int, len(names)*2)
	for i, field := range names {
		seen[strings.ToLower(field.Name)] = i
	}
	for i, field := range h.fields() {
		if field.Name == "" {
			field.Name = names[i].Name
		}
		lower := strings.ToLower(field.Name)
		if !identityHeaderName.MatchString(field.Name) || reservedIdentityHeader(lower) {
			return fmt.Errorf("%w: 身份请求头名称无效或属于 HTTP 保留字段", ErrBadInput)
		}
		if other, exists := seen[lower]; exists && other != i {
			return fmt.Errorf("%w: 身份请求头名称不得重复或占用其他字段的默认名称", ErrBadInput)
		}
		seen[lower] = i
	}
	return nil
}

func readIdentityHeaders(raw []byte, hasKey bool) (*IdentityHeaders, error) {
	// Existing sites retain the empty database default on the routing hot path.
	if string(raw) == "{}" {
		h := DefaultIdentityHeaders()
		h.HasKey = hasKey
		return &h, nil
	}
	var h IdentityHeaders
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	if err := h.normalize(); err != nil {
		return nil, err
	}
	h.HasKey = hasKey
	return &h, nil
}

func identityKeyPurpose(siteID int64) string {
	return fmt.Sprintf("site.%d.identity-headers.key", siteID)
}

// saveIdentityHeaders runs in the transaction that created or locked the site.
// Existing keys are retained when an older client edits a site or the form is left blank.
func (v *Site) saveIdentityHeaders(ctx context.Context, tx *sql.Tx, stored []byte) error {
	config := v.IdentityHeaders
	if config == nil {
		var err error
		config, err = readIdentityHeaders(stored, len(v.identityKeyCipher) != 0)
		if err != nil {
			return err
		}
	} else {
		h := *config
		config = &h
		if err := config.normalize(); err != nil {
			return err
		}
		// Key availability is derived from the ciphertext, never accepted as input.
		config.HasKey = false
		raw, err := json.Marshal(config)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE sites SET identity_headers=$2 WHERE id=$1", v.ID, string(raw)); err != nil {
			return err
		}
	}

	if v.ClearIdentityHeaderKey || v.IdentityHeaderKey != "" {
		var cipher []byte
		if v.IdentityHeaderKey != "" {
			if v.ClearIdentityHeaderKey {
				return fmt.Errorf("%w: 不能同时设置和清除身份传递密钥", ErrBadInput)
			}
			raw, err := base64.RawURLEncoding.Strict().DecodeString(v.IdentityHeaderKey)
			if err != nil || len(v.IdentityHeaderKey) != 43 || len(raw) != 32 {
				return fmt.Errorf("%w: 身份传递密钥应为 32 字节的无填充 Base64URL 编码", ErrBadInput)
			}
			cipher, err = SealSetting(ctx, tx, identityKeyPurpose(v.ID), v.IdentityHeaderKey)
			if err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE sites SET identity_key_cipher=$2 WHERE id=$1", v.ID, cipher); err != nil {
			return err
		}
		v.identityKeyCipher = cipher
	}
	config.HasKey = len(v.identityKeyCipher) != 0
	v.IdentityHeaderKey = ""
	v.ClearIdentityHeaderKey = false
	v.IdentityHeaders = config
	return nil
}

// IdentityHeaderKey reveals the current setting only after a caller authorizes the administrator.
func (s *Store) IdentityHeaderKey(ctx context.Context, siteID int64) (string, error) {
	var cipher []byte
	err := s.DB.QueryRowContext(ctx, "SELECT identity_key_cipher FROM sites WHERE id=$1 AND deleted_at IS NULL", siteID).Scan(&cipher)
	if err != nil || len(cipher) == 0 {
		return "", err
	}
	return OpenSetting(ctx, s.DB, identityKeyPurpose(siteID), cipher)
}

// DataPlaneIdentityHeaderKey uses the routing query's consistent snapshot of the
// destination, header mappings and key, even if an administrator rotates it mid-request.
func (s *Store) DataPlaneIdentityHeaderKey(ctx context.Context, site Site) (string, error) {
	if site.IdentityHeaders == nil || !site.IdentityHeaders.HasKey {
		return "", nil
	}
	if len(site.identityKeyCipher) == 0 {
		return "", errors.New("identity key missing from route snapshot")
	}
	return OpenSetting(ctx, s.DB, identityKeyPurpose(site.ID), site.identityKeyCipher)
}
