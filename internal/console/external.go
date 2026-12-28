package console

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/turnstile"
)

// ExternalProvider contains deployment configuration, never identity-provider
// tokens. The optional client secret is resolved only during the code exchange.
type ExternalProvider struct {
	ID              string `toml:"id"`
	Name            string `toml:"name"`
	Issuer          string `toml:"issuer"`
	ClientID        string `toml:"client_id"`
	ClientSecretEnv string `toml:"client_secret_env"`
}

type ExternalLogin struct {
	origin    string
	providers []ExternalProvider
}

var externalID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func trustedExternalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && (strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback())
}

func NewExternalLogin(origin string, providers []ExternalProvider) (*ExternalLogin, error) {
	seen := make(map[string]bool)
	for _, p := range providers {
		if !externalID.MatchString(p.ID) || strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.ClientID) == "" || seen[p.ID] {
			return nil, errors.New("external_oidc requires a unique lowercase id, name and client_id")
		}
		if !trustedExternalURL(p.Issuer) || strings.ContainsAny(p.Issuer, "?#") {
			return nil, fmt.Errorf("external_oidc %s requires an HTTPS issuer (HTTP is supported on loopback)", p.ID)
		}
		if p.ClientSecretEnv != "" && !envName.MatchString(p.ClientSecretEnv) {
			return nil, fmt.Errorf("invalid client_secret_env for external_oidc %s", p.ID)
		}
		seen[p.ID] = true
	}
	return &ExternalLogin{origin: strings.TrimRight(origin, "/"), providers: providers}, nil
}

type externalOption struct {
	ID, Name string
	Enabled  bool
}

func (s *ExternalLogin) loginOptions() []externalOption {
	var options []externalOption
	if s != nil {
		for _, p := range s.providers {
			options = append(options, externalOption{ID: p.ID, Name: p.Name})
		}
	}
	return options
}

func (s *ExternalLogin) profileOptions(ctx context.Context, db *store.Store, id int64) ([]externalOption, error) {
	options := s.loginOptions()
	if len(options) == 0 {
		return options, nil
	}
	enabled, err := db.ExternalProviders(ctx, id)
	if err != nil {
		return nil, err
	}
	for i, p := range s.providers {
		options[i].Enabled = enabled[p.ID] == p.Issuer
	}
	return options, nil
}

func (c console) registerExternal(mux *http.ServeMux) {
	if c.external == nil {
		return
	}
	for _, p := range c.external.providers {
		base := "/login/external/" + p.ID
		mux.HandleFunc("POST "+base, checkedForm(func(w http.ResponseWriter, r *http.Request) { c.startExternal(w, r, p) }))
		mux.HandleFunc("GET "+base+"/callback", func(w http.ResponseWriter, r *http.Request) { c.finishExternal(w, r, p) })
		settings := c.authorized(false, func(w http.ResponseWriter, r *http.Request, u store.User) { c.setExternal(w, r, u, p) })
		mux.HandleFunc("POST /profile/external/"+p.ID, audit.Manage(c.store.DB, "console", "user.external_login", checkedForm(settings)))
	}
}

func (c console) setExternal(w http.ResponseWriter, r *http.Request, u store.User, p ExternalProvider) {
	audit.ManagementTarget(r, u.ID, 0, u.Username)
	enabled := r.PostForm.Get("enabled")
	if enabled != "true" && enabled != "false" {
		http.Error(w, "无效的登录方式设置。", 400)
		return
	}
	err := c.store.SetExternalProvider(r.Context(), u.ID, p.ID, p.Issuer, enabled == "true")
	switch {
	case errors.Is(err, store.ErrExternalEmailRequired):
		c.renderProfile(w, r, u, 400, "请先添加邮箱，再启用外部登录。", nil)
	case errors.Is(err, sql.ErrNoRows):
		audit.ManagementFailed(r, "login_required")
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	case err != nil:
		dbFailure(w, err)
	default:
		http.Redirect(w, r, "/profile#external-login", http.StatusSeeOther)
	}
}

func externalDigest(value string) []byte {
	h := sha256.Sum256([]byte(value))
	return h[:]
}

// Compare the authority the browser sends, without changing the exact
// redirect URI registered with the provider.
func matchesExternalHost(origin *url.URL, host string) bool {
	defaultPort := uint64(80)
	if origin.Scheme == "https" {
		defaultPort = 443
	}
	normalize := func(authority string) string {
		_, port, err := net.SplitHostPort(authority)
		if err != nil {
			// No explicit port, e.g. "home" or "[::1]".
			return authority
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return ""
		}
		hostname := strings.TrimSuffix(authority, ":"+port)
		if n == defaultPort {
			return hostname
		}
		return hostname + ":" + strconv.FormatUint(n, 10)
	}
	registered := normalize(origin.Host)
	return registered != "" && strings.EqualFold(registered, normalize(host))
}

var externalClient = &http.Client{
	Timeout: 12 * time.Second,
	CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) > 5 || next.URL.Scheme != via[0].URL.Scheme || !strings.EqualFold(next.URL.Host, via[0].URL.Host) {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

func (s *ExternalLogin) discovery(ctx context.Context, p ExternalProvider) (*oidc.Provider, oauth2.Config, error) {
	op, err := oidc.NewProvider(ctx, p.Issuer)
	if err != nil {
		return nil, oauth2.Config{}, err
	}
	endpoint := op.Endpoint()
	var meta struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := op.Claims(&meta); err != nil || !trustedExternalURL(endpoint.AuthURL) || !trustedExternalURL(endpoint.TokenURL) || !trustedExternalURL(meta.JWKS) ||
		(op.UserInfoEndpoint() != "" && !trustedExternalURL(op.UserInfoEndpoint())) {
		return nil, oauth2.Config{}, errors.New("invalid OIDC endpoint metadata")
	}
	if p.ClientSecretEnv == "" {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	return op, oauth2.Config{
		ClientID: p.ClientID, Endpoint: endpoint, RedirectURL: s.origin + "/login/external/" + p.ID + "/callback",
		Scopes: []string{oidc.ScopeOpenID, "email"},
	}, nil
}

func (c console) externalFailure(w http.ResponseWriter, r *http.Request, status int, reason, message, next string) {
	audit.Write(c.store.DB, r, audit.Event{Kind: "account_login", Method: "external_oidc", Result: "failure", Reason: reason})
	path := "/login"
	if next != "" {
		path += "?" + url.Values{"continue": {next}}.Encode()
	}
	c.render(w, r, status, "external-error.html", map[string]any{"title": "外部登录失败", "error": message, "retry": path})
}

func (c console) startExternal(w http.ResponseWriter, r *http.Request, p ExternalProvider) {
	next, ok := continuation(r.PostForm.Get("continue"))
	if !ok {
		http.Error(w, "无效的登录返回地址", 400)
		return
	}
	// A split-port control plane can be opened under an alias. The CSRF
	// browser binding must be issued on the registered callback origin.
	origin, _ := url.Parse(c.external.origin)
	if !matchesExternalHost(origin, r.Host) {
		path := c.external.origin + "/login"
		if next != "" {
			path += "?" + url.Values{"continue": {next}}.Encode()
		}
		http.Redirect(w, r, path, 303)
		return
	}
	if !c.checkCaptcha(w, r, turnstile.Login, "external_oidc", "") {
		return
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), externalClient), 12*time.Second)
	defer cancel()
	_, cfg, err := c.external.discovery(ctx, p)
	if err != nil {
		c.externalFailure(w, r, 502, "provider_unavailable", "暂时无法连接外部身份提供方。", next)
		return
	}
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	if _, err = c.store.DB.ExecContext(ctx, `DELETE FROM external_login_requests WHERE expires_at<=now()`); err != nil {
		dbFailure(w, err)
		return
	}
	_, err = c.store.DB.ExecContext(ctx, `INSERT INTO external_login_requests(state_hash,browser_hash,provider_id,issuer,client_id,nonce,verifier,continuation,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+interval '5 minutes')`,
		externalDigest(state), externalDigest(csrfValue(r)), p.ID, p.Issuer, p.ClientID, nonce, verifier, next)
	if err != nil {
		dbFailure(w, err)
		return
	}
	http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), 303)
}

var errExternalClaims = errors.New("external identity does not have a verified email")

func verifiedExternalEmail(ctx context.Context, p *oidc.Provider, cfg oauth2.Config, token *oauth2.Token, nonce string) (string, error) {
	raw, _ := token.Extra("id_token").(string)
	id, err := p.VerifierContext(ctx, &oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw)
	if err != nil || id.Subject == "" || id.Nonce != nonce {
		return "", errors.New("invalid external ID token")
	}
	if id.AccessTokenHash != "" {
		if err := id.VerifyAccessToken(token.AccessToken); err != nil {
			return "", err
		}
	}
	var claims struct {
		Email           string `json:"email"`
		Verified        bool   `json:"email_verified"`
		AuthorizedParty string `json:"azp"`
	}
	if err := id.Claims(&claims); err != nil {
		return "", err
	}
	if (claims.AuthorizedParty != "" || len(id.Audience) > 1) && claims.AuthorizedParty != cfg.ClientID {
		return "", errors.New("incorrect authorized party in external ID token")
	}
	if claims.Email != "" && claims.Verified {
		return claims.Email, nil
	}
	if p.UserInfoEndpoint() == "" {
		return "", errExternalClaims
	}
	userinfo, err := p.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil {
		return "", err
	}
	if userinfo.Subject != id.Subject || userinfo.Email == "" || !userinfo.EmailVerified {
		return "", errExternalClaims
	}
	return userinfo.Email, nil
}

func (c console) finishExternal(w http.ResponseWriter, r *http.Request, p ExternalProvider) {
	q := r.URL.Query()
	state, browser := q.Get("state"), csrfValue(r)
	var verifier, nonce, next string
	if state == "" || len(state) > 128 || browser == "" {
		c.externalFailure(w, r, 400, "invalid_state", "登录请求已失效，请重新开始。", "")
		return
	}
	err := c.store.DB.QueryRowContext(r.Context(), `DELETE FROM external_login_requests WHERE state_hash=$1 AND browser_hash=$2 AND provider_id=$3
		AND issuer=$4 AND client_id=$5 AND expires_at>now() RETURNING nonce,verifier,continuation`,
		externalDigest(state), externalDigest(browser), p.ID, p.Issuer, p.ClientID).Scan(&nonce, &verifier, &next)
	if errors.Is(err, sql.ErrNoRows) {
		c.externalFailure(w, r, 400, "invalid_state", "登录请求已失效，请重新开始。", "")
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" || (q.Has("iss") && q.Get("iss") != p.Issuer) {
		c.externalFailure(w, r, 401, "provider_rejected", "外部身份提供方未完成本次授权。", next)
		return
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), externalClient), 12*time.Second)
	defer cancel()
	op, cfg, err := c.external.discovery(ctx, p)
	if err != nil {
		c.externalFailure(w, r, 502, "provider_unavailable", "暂时无法连接外部身份提供方。", next)
		return
	}
	if p.ClientSecretEnv != "" {
		cfg.ClientSecret = os.Getenv(p.ClientSecretEnv)
		if cfg.ClientSecret == "" {
			c.externalFailure(w, r, 503, "provider_unavailable", "外部登录未配置完整。", next)
			return
		}
	}
	token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		c.externalFailure(w, r, 401, "exchange_failed", "外部登录授权码校验失败，请重新登录。", next)
		return
	}
	email, err := verifiedExternalEmail(ctx, op, cfg, token, nonce)
	if err != nil {
		reason, message := "invalid_identity", "外部身份校验失败，请重新登录。"
		if errors.Is(err, errExternalClaims) {
			reason, message = "unverified_email", "外部身份提供方未返回已验证的邮箱。"
		}
		c.externalFailure(w, r, 401, reason, message, next)
		return
	}
	u, session, err := c.store.LoginExternal(r.Context(), p.ID, p.Issuer, email)
	if errors.Is(err, store.ErrCredentials) {
		c.externalFailure(w, r, 403, "external_login_not_enabled", "此邮箱没有匹配到已启用该登录方式的账户。", next)
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	audit.Write(c.store.DB, r, audit.Event{Kind: "account_login", Method: "external_oidc", Result: "success", Username: u.Username})
	setControlCookie(w, r, session)
	if next == "" {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}
