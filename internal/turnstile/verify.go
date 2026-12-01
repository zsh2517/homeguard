package turnstile

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"homelab-gateway/internal/clientip"
	"homelab-gateway/internal/store"
)

const Field = "cf-turnstile-response"
const siteverify = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

var client = &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
var ErrChallenge = errors.New("captcha required")
var errSiteverify = errors.New("Turnstile Siteverify is unavailable")

func Failure(err error) (int, string, string) {
	if errors.Is(err, ErrChallenge) {
		return http.StatusForbidden, "captcha_required", "请重新完成人机验证后再试。"
	}
	return http.StatusServiceUnavailable, "captcha_unavailable", "验证码服务暂时不可用，请稍后重试。"
}

func Check(r *http.Request, db *sql.DB, action Action, token string) error {
	s, err := Load(r.Context(), db)
	if err != nil || !s.active(action) {
		return err
	}
	if token == "" || len(token) > 2048 {
		return ErrChallenge
	}
	var sealed []byte
	if err = db.QueryRowContext(r.Context(), "SELECT encrypted_secret FROM turnstile_settings WHERE singleton").Scan(&sealed); err != nil {
		return err
	}
	secret, err := store.OpenSetting(r.Context(), db, secretPurpose, sealed)
	if err != nil {
		return err
	}
	if err = verify(r.Context(), client, siteverify, secret, token, r.Host, action, clientip.FromRequest(r)); err != nil {
		return err
	}
	// Accept each verified token exactly once, including simultaneous requests
	// that were positively verified at different edge locations.
	sum := sha256.Sum256([]byte(token))
	res, err := db.ExecContext(r.Context(), `WITH expired AS (DELETE FROM turnstile_redemptions WHERE expires_at<=now())
		INSERT INTO turnstile_redemptions(token_hash,expires_at) VALUES($1,now()+interval '6 minutes') ON CONFLICT DO NOTHING`, sum[:])
	if err != nil {
		return err
	}
	count, err := res.RowsAffected()
	if err == nil && count != 1 {
		return ErrChallenge
	}
	return err
}

func verify(ctx context.Context, client *http.Client, endpoint, secret, token, host string, action Action, remote netip.Addr) error {
	form := url.Values{"secret": {secret}, "response": {token}}
	if remote.IsValid() {
		form.Set("remoteip", remote.String())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return errSiteverify
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errSiteverify
	}
	var data struct {
		Success  bool     `json:"success"`
		Hostname string   `json:"hostname"`
		Action   Action   `json:"action"`
		Errors   []string `json:"error-codes"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&data); err != nil {
		return errSiteverify
	}
	if !data.Success {
		for _, code := range data.Errors {
			if code == "internal-error" || code == "invalid-input-secret" || code == "missing-input-secret" {
				return errSiteverify
			}
		}
		return ErrChallenge
	}
	expected := (&url.URL{Host: host}).Hostname()
	if expected == "" || !strings.EqualFold(strings.TrimSuffix(expected, "."), strings.TrimSuffix(data.Hostname, ".")) || data.Action != action {
		return ErrChallenge
	}
	return nil
}
