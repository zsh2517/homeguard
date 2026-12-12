package identity

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/visitor"
)

const sessionCookie = "hg_session"

func randomValue() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func cookie(w http.ResponseWriter, origin, name, value, path string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, MaxAge: age,
		Secure: strings.HasPrefix(origin, "https://"), HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
func unavailable(w http.ResponseWriter, site store.Site, err error) {
	if errors.Is(err, errRouteRemoved) {
		visitor.Error(w, store.Site{}, http.StatusNotFound, "站点不存在", "这个域名没有对应的已启用站点，请确认访问地址。")
		return
	}
	log.Printf("gateway identity unavailable: %v", err)
	visitor.Error(w, site, http.StatusServiceUnavailable, "登录服务暂时不可用", "请稍后重试。")
}
func (s *Service) oauth(site store.Site) oauth2.Config {
	return oauth2.Config{ClientID: strconv.FormatInt(site.ID, 10), RedirectURL: site.PublicURL + CallbackPath,
		Endpoint: oauth2.Endpoint{AuthURL: s.issuer + authorizePath, TokenURL: s.issuer + tokenPath, AuthStyle: oauth2.AuthStyleInParams},
		Scopes:   []string{oidc.ScopeOpenID}}
}

// Admit handles the RP callback and returns the verified identity for a
// forwarded request. A nil return means the response has already been sent.
func (s *Service) Admit(w http.ResponseWriter, r *http.Request, site store.Site) *store.SitePrincipal {
	if !site.Enabled {
		http.NotFound(w, r)
		return nil
	}
	if r.URL.Path == visitor.ScriptPath {
		visitor.Script(w, r)
		return nil
	}
	if r.URL.Path == CallbackPath {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		s.callback(w, r, site)
		return nil
	}
	if r.URL.Path == loginPath || r.URL.Path == accountPath {
		s.siteLogin(w, r, site)
		return nil
	}
	return admitRequest(w, r, site, func(raw string) (bool, store.SitePrincipal, error) {
		return s.db.SiteSessionIdentity(r.Context(), site.ID, digest(raw), site.IdentityHeaders)
	}, s.recordAccess)
}

// Both local and remote gateways evaluate the same site policy once the form
// and OIDC endpoints have been handled. Only credential lookup and audit delivery differ.
func admitRequest(w http.ResponseWriter, r *http.Request, site store.Site, check func(string) (bool, store.SitePrincipal, error), record func(*http.Request, store.Site, audit.Event)) *store.SitePrincipal {
	public := site.Policy == "public"
	c, err := r.Cookie(sessionCookie)
	hasSiteCookie := err == nil && len(c.Value) == 43
	if public {
		principal := store.SitePrincipal{Method: "anonymous"}
		event := audit.Event{Result: "success", Method: "public"}
		if hasSiteCookie && site.IdentityHeaders != nil && site.IdentityHeaders.Enabled {
			allowed, verified, err := check(c.Value)
			switch {
			case err == nil && allowed:
				principal = verified
				event.Method, event.Username = verified.Method, verified.Username
			case err != nil && !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, store.ErrSitePasswordDisabled) && !errors.Is(err, store.ErrSitePasswordExpired):
				unavailable(w, site, err)
				return nil
			}
		}
		record(r, site, event)
		return &principal
	}
	w.Header().Set("Cache-Control", "private, no-store")
	missing := audit.Event{Result: "failure", Reason: "authentication_required"}
	if hasSiteCookie {
		allowed, principal, err := check(c.Value)
		event := audit.Event{Result: "failure", Method: principal.Method, Username: principal.Username}
		if err == nil {
			if allowed {
				event.Result = "success"
				record(r, site, event)
				return &principal
			}
			event.Reason = "access_denied"
			admissionFailure(w, r, site, loginState{outcome: "denied"})
			record(r, site, event)
			return nil
		}
		if errors.Is(err, store.ErrSitePasswordDisabled) || errors.Is(err, store.ErrSitePasswordExpired) {
			cookie(w, site.PublicURL, sessionCookie, "", "/", -1)
			reason := "password_disabled"
			if errors.Is(err, store.ErrSitePasswordExpired) {
				reason = "password_expired"
			}
			event.Reason = reason
			record(r, site, event)
			admissionFailure(w, r, site, loginState{notice: reason})
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			unavailable(w, site, err)
			return nil
		}
		if principal.Method != "" {
			// A known session expired, as distinct from an anonymous request or unknown cookie.
			event.Reason = "session_expired"
			missing = event
		}
		cookie(w, site.PublicURL, sessionCookie, "", "/", -1)
	}
	record(r, site, missing)
	// A redirected browser request can only safely resume a GET. Never replay a body.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		visitor.Error(w, site, http.StatusUnauthorized, "需要登录", "请在浏览器中登录此站点后重新发送请求。")
		return nil
	}
	path := returnPath(r.URL.RequestURI())
	if site.PasswordAuth || site.UserAuth {
		redirectToSite(w, r, site, loginURL(loginPath, path))
	} else {
		visitor.Error(w, site, 403, "站点无法登录", "此站点没有已启用的登录方式。")
	}
	return nil
}

func admissionFailure(w http.ResponseWriter, r *http.Request, site store.Site, state loginState) {
	path := returnPath(r.URL.RequestURI())
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		redirectToSite(w, r, site, state.location(loginPath, path))
		return
	}
	status, message := state.feedback()
	siteError(w, site, path, status, "无法访问站点", message)
}

func (s *Service) begin(w http.ResponseWriter, r *http.Request, site store.Site, path string, silent bool, login loginState) {
	state, nonce, browser := randomValue(), randomValue(), randomValue()
	verifier := oauth2.GenerateVerifier()
	// Expiry indexes keep cleanup independent of active sessions.
	_, err := s.db.DB.ExecContext(r.Context(), `WITH old_requests AS (DELETE FROM oidc_requests WHERE expires_at <= now()),
        old_grants AS (DELETE FROM oidc_grants WHERE expires_at <= now()), old_sessions AS (`+store.PruneSiteSessionsSQL+`)
        INSERT INTO oidc_requests(state_hash,browser_hash,site_id,nonce,verifier,return_path,silent,login_notice)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, digest(state), flowBinding(site, browser), site.ID, nonce, verifier, path, silent, passwordNotice(login.notice))
	if err != nil {
		unavailable(w, site, err)
		return
	}
	cookie(w, site.PublicURL, "hg_flow_"+state, browser, CallbackPath, 300)
	cfg := s.oauth(site)
	options := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if silent {
		options = append(options, oauth2.SetAuthURLParam("prompt", "none"))
	} else if login.outcome == "denied" {
		// Require a fresh sign-in without logging the previous account out.
		// The only continuation is our own freshly generated OIDC request.
		cfg.Endpoint.AuthURL = authorizePath
		params := url.Values{"reauth": {"1"}, "continue": {cfg.AuthCodeURL(state, options...)}}
		http.Redirect(w, r, s.issuer+"/login?"+params.Encode(), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, cfg.AuthCodeURL(state, options...), http.StatusSeeOther)
}

func flowBinding(site store.Site, browser string) string {
	return digest(site.PublicURL + "\x00" + browser)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request, site store.Site) {
	path := "/"
	var silent bool
	var notice string
	event := audit.Event{Kind: "oidc_login", Result: "failure", Method: "account"}
	// Only after consuming a browser- and site-bound state may the stored return
	// path and its previous password error be used to resume the interstitial.
	resume := func(outcome string) {
		state := loginState{checked: true, notice: notice, outcome: outcome}
		redirectToSite(w, r, site, state.location(loginPath, path))
	}
	reject := func(status int, reason, message string) {
		event.Reason = reason
		s.record(r, site, event)
		if silent {
			if reason == "account_session_expired" || reason == "method_disabled" {
				resume("")
			} else {
				resume("unavailable")
			}
			return
		}
		siteError(w, site, path, status, "无法登录站点", message)
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		reject(405, "invalid_method", "请从站点访问地址重新发起登录。")
		return
	}
	if !siteOriginMatches(r, site) {
		reject(400, "invalid_origin", "登录地址无效，请从站点访问地址重新登录。")
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	if len(state) != 43 {
		reject(400, "invalid_state", "登录请求无效，请重新打开站点。")
		return
	}
	flow := "hg_flow_" + state
	browser, err := r.Cookie(flow)
	if err != nil {
		reject(400, "missing_flow_cookie", "登录请求已过期，请重新打开站点。")
		return
	}
	var nonce, verifier string
	err = s.db.DB.QueryRowContext(r.Context(), `DELETE FROM oidc_requests
        WHERE state_hash=$1 AND browser_hash=$2 AND site_id=$3 AND expires_at>now()
        RETURNING nonce,verifier,return_path,silent,login_notice`, digest(state), flowBinding(site, browser.Value), site.ID).Scan(&nonce, &verifier, &path, &silent, &notice)
	cookie(w, site.PublicURL, flow, "", CallbackPath, -1)
	if errors.Is(err, sql.ErrNoRows) {
		reject(400, "invalid_state", "登录请求已过期，请重新打开站点。")
		return
	}
	if err != nil {
		unavailable(w, site, err)
		return
	}
	if silent && q.Get("error") == "login_required" {
		resume("")
		return
	}
	if q.Get("error") == "access_denied" {
		event.Reason = "access_denied"
		s.record(r, site, event)
		resume("denied")
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		reject(http.StatusForbidden, "authorization_failed", "账户授权未完成，请重新登录。")
		return
	}
	if !site.UserAuth {
		reject(http.StatusForbidden, "method_disabled", "此站点已关闭账户登录。")
		return
	}

	cfg := s.oauth(site)
	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, s.client)
	token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		var oauthErr *oauth2.RetrieveError
		if errors.As(err, &oauthErr) && oauthErr.Response != nil && oauthErr.Response.StatusCode >= 500 {
			reject(503, "provider_unavailable", "登录服务暂时不可用，请稍后重试。")
			return
		}
		reject(400, "invalid_code", "登录授权已失效，请重新登录。")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	verifierID := oidc.NewVerifier(s.issuer, s.publicKeys, &oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: []string{oidc.RS256}})
	id, err := verifierID.Verify(ctx, raw)
	if err != nil || id.Nonce != nonce {
		reject(400, "invalid_identity_token", "账户登录凭据无效，请重新登录。")
		return
	}
	var claims struct {
		SID string `json:"sid"`
	}
	userID, err := strconv.ParseInt(id.Subject, 10, 64)
	if err != nil || id.Claims(&claims) != nil || claims.SID == "" {
		reject(400, "invalid_identity_claims", "账户登录凭据无效，请重新登录。")
		return
	}
	session := randomValue()
	var allowed bool
	err = s.db.DB.QueryRowContext(ctx, `WITH actor AS (
        SELECT c.id,c.expires_at,u.username,u.id AS user_id FROM control_sessions c JOIN users u ON u.id=c.user_id
        WHERE c.id=$3 AND u.id=$4 AND u.enabled AND u.deleted_at IS NULL AND c.expires_at>now()
    ), issued AS (
        INSERT INTO site_sessions(id,site_id,control_id,expires_at)
        SELECT $1,s.id,a.id,a.expires_at FROM sites s, actor a
        WHERE s.id=$2 AND s.user_auth AND s.enabled AND s.deleted_at IS NULL AND (s.policy IN ('public','authenticated')
        OR EXISTS (SELECT FROM site_grants g WHERE g.site_id=s.id AND g.user_id=a.user_id AND g.deleted_at IS NULL))
        FOR SHARE OF s RETURNING 1)
    SELECT username,EXISTS(SELECT FROM issued) FROM actor`, digest(session), site.ID, claims.SID, userID).Scan(&event.Username, &allowed)
	if errors.Is(err, sql.ErrNoRows) {
		reject(403, "account_session_expired", "账户登录已失效，请重新打开站点。")
		return
	}
	if err != nil {
		unavailable(w, site, err)
		return
	}
	if !allowed {
		event.Reason = "access_denied"
		s.record(r, site, event)
		resume("denied")
		return
	}
	event.Result = "success"
	s.record(r, site, event)
	cookie(w, site.PublicURL, sessionCookie, session, "/", int(store.SessionLifetime.Seconds()))
	redirectToSite(w, r, site, returnPath(path))
}
