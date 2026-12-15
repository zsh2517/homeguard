package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/turnstile"
	"homelab-gateway/internal/visitor"
)

const loginPath = "/_gateway/login"
const accountPath = loginPath + "/account"
const siteCSRF = "hg_site_csrf"

func returnPath(raw string) string {
	u, err := url.ParseRequestURI(raw)
	if err != nil || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || u.IsAbs() ||
		strings.Contains(u.Path, "\\") || strings.ContainsAny(u.Path, "\r\n") {
		return "/"
	}
	switch path.Clean(u.Path) {
	case loginPath, accountPath, CallbackPath, visitor.ScriptPath:
		return "/"
	}
	return u.RequestURI()
}

func loginURL(path, dest string) string {
	return loginState{}.location(path, dest)
}

func siteOriginMatches(r *http.Request, site store.Site) bool {
	// The gateway receives HTTP from its TLS proxy. Compare the requested
	// authority using the registered origin's default port.
	scheme, _, ok := strings.Cut(site.PublicURL, "://")
	return ok && matchesHTTPOrigin(site.PublicURL, scheme+"://"+strings.ToLower(r.Host))
}

// location is a root-relative returnPath or a generated login route. Keep
// it relative on the registered host so the browser retains its transport.
func redirectToSite(w http.ResponseWriter, r *http.Request, site store.Site, location string) {
	if !siteOriginMatches(r, site) {
		location = site.PublicURL + location
	}
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}

type loginState struct {
	notice  string
	outcome string
	checked bool
}

// Only fixed hints may travel through the browser. None influence authorization.
func passwordNotice(value string) string {
	switch value {
	case "password_expired", "password_disabled", "invalid_password":
		return value
	}
	return ""
}

func (state loginState) location(route, dest string) string {
	query := url.Values{"return": {returnPath(dest)}}
	if note := passwordNotice(state.notice); note != "" {
		query.Set("notice", note)
	}
	if state.checked {
		query.Set("checked", "1")
	}
	if state.outcome == "denied" || state.outcome == "unavailable" {
		query.Set("outcome", state.outcome)
	}
	return route + "?" + query.Encode()
}

func (state loginState) feedback() (int, string) {
	status := http.StatusOK
	var messages []string
	switch state.notice {
	case "password_disabled":
		status = http.StatusForbidden
		messages = append(messages, "这个独立密码已停用，请使用其他凭据或联系管理员。")
	case "password_expired":
		status = http.StatusForbidden
		messages = append(messages, "这个独立密码已过期，请使用其他凭据或联系管理员。")
	case "invalid_password":
		status = http.StatusUnauthorized
		messages = append(messages, "独立密码错误，请重新输入。")
	}
	switch state.outcome {
	case "denied":
		status = http.StatusForbidden
		messages = append(messages, "当前账户没有访问此站点的权限。")
	case "unavailable":
		if status == http.StatusOK {
			status = http.StatusServiceUnavailable
		}
		messages = append(messages, "暂时无法确认账户状态，可手动重试。")
	}
	return status, strings.Join(messages, " ")
}

func siteError(w http.ResponseWriter, site store.Site, path string, status int, title, message string) {
	values := map[string]any{"message": message}
	if site.UserAuth {
		values["account_url"] = loginURL(accountPath, path)
	}
	if site.PasswordAuth {
		values["retry_url"] = loginURL(loginPath, path)
		values["retry_label"] = "使用独立密码登录"
	}
	visitor.Page(w, site, status, title, values)
}

// Include both the site and the return target in the signature so a form from
// one origin cannot be transplanted onto another registered site. Keep the
// browser binding stable for multiple tabs.
func (s *Service) formToken(browser string, site store.Site, path string) string {
	mac := hmac.New(sha256.New, s.formKey)
	fmt.Fprintf(mac, "%s\x00%d\x00%s\x00%s", browser, site.ID, site.PublicURL, path)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func siteBrowser(r *http.Request) string {
	c, err := r.Cookie(siteCSRF)
	if err != nil {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 {
		return ""
	}
	return c.Value
}

func (s *Service) loginForm(w http.ResponseWriter, r *http.Request, site store.Site, path string, state loginState) {
	status, message := state.feedback()
	data := map[string]any{"return_path": path, "password_form": site.PasswordAuth, "message": message, "checked": state.checked}
	if site.PasswordAuth {
		if s.db.Store != nil {
			settings, err := turnstile.Load(r.Context(), s.db.DB)
			if err != nil {
				unavailable(w, site, err)
				return
			}
			settings.Widget(turnstile.SitePassword, data)
		}
		browser := siteBrowser(r)
		if browser == "" {
			browser = randomValue()
		}
		cookie(w, site.PublicURL, siteCSRF, browser, loginPath, 600)
		data["csrf_token"] = s.formToken(browser, site, path)
	}
	if site.UserAuth {
		data["switch_account"] = state.outcome == "denied"
		data["account_url"] = state.location(accountPath, path)
		if !state.checked && state.outcome != "denied" {
			data["probe_url"] = s.issuer + "/oidc/account-status?" + url.Values{"site_id": {strconv.FormatInt(site.ID, 10)}}.Encode()
			data["silent_url"] = state.location(accountPath, path) + "&prompt=none"
			denied := loginState{notice: state.notice, checked: true, outcome: "denied"}
			data["denied_url"] = denied.location(loginPath, path)
		}
	}
	visitor.Page(w, site, status, "登录", data)
}

// On password-enabled sites the visitor can authenticate without ever contacting the OP.
func (s *Service) siteLogin(w http.ResponseWriter, r *http.Request, site store.Site) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	query := r.URL.Query()
	path := returnPath(query.Get("return"))
	if site.Policy == "public" {
		redirectToSite(w, r, site, path)
		return
	}
	state := loginState{notice: passwordNotice(query.Get("notice")), outcome: query.Get("outcome"), checked: query.Get("checked") == "1"}
	if !siteOriginMatches(r, site) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			http.Redirect(w, r, site.PublicURL+state.location(loginPath, path), http.StatusSeeOther)
			return
		}
		visitor.Error(w, site, 403, "登录地址不正确", "请从站点的访问地址重新登录。")
		return
	}
	if r.URL.Path == accountPath {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			visitor.Error(w, site, 405, "请求方式不支持", "请重新打开站点。")
			return
		}
		if !site.UserAuth {
			siteError(w, site, path, 403, "账户登录已关闭", "此站点尚未启用账户登录。")
			return
		}
		s.begin(w, r, site, path, query.Get("prompt") == "none", state)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if !site.PasswordAuth && !site.UserAuth {
			visitor.Error(w, site, 403, "站点无法登录", "此站点没有已启用的登录方式。")
			return
		}
		if c, err := r.Cookie(sessionCookie); err == nil && len(c.Value) == 43 {
			ok, _, _, err := s.db.CheckSiteSession(r.Context(), site.ID, digest(c.Value))
			switch {
			case err == nil && ok:
				redirectToSite(w, r, site, path)
				return
			case errors.Is(err, store.ErrSitePasswordExpired):
				state.notice = "password_expired"
			case errors.Is(err, store.ErrSitePasswordDisabled):
				state.notice = "password_disabled"
			case err != nil && !errors.Is(err, sql.ErrNoRows):
				unavailable(w, site, err)
				return
			}
			if err != nil {
				cookie(w, site.PublicURL, sessionCookie, "", "/", -1)
			}
		}
		s.loginForm(w, r, site, path, state)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		visitor.Error(w, site, 405, "请求方式不支持", "请使用站点登录表单。")
		return
	}
	if !site.PasswordAuth {
		visitor.Error(w, site, 403, "独立密码登录已关闭", "请重新打开站点，选择可用的登录方式。")
		return
	}
	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		visitor.Error(w, site, 403, "登录请求无效", "请在本站打开登录页后再试。")
		return
	}
	content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || content != "application/x-www-form-urlencoded" {
		visitor.Error(w, site, 415, "表单格式错误", "请使用站点登录表单。")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err = r.ParseForm(); err != nil {
		visitor.Error(w, site, 400, "无法读取登录表单", "请重新打开站点登录页。")
		return
	}
	path = returnPath(r.PostForm.Get("return"))
	state = loginState{checked: r.PostForm.Get("checked") == "1"}
	browser := siteBrowser(r)
	if browser == "" || !hmac.Equal([]byte(s.formToken(browser, site, path)), []byte(r.PostForm.Get("csrf_token"))) {
		siteError(w, site, path, 403, "登录表单已失效", "请重新打开登录页后再试。")
		return
	}
	if err := turnstile.Check(r, s.db.DB, turnstile.SitePassword, r.PostForm.Get(turnstile.Field)); err != nil {
		status, reason, message := turnstile.Failure(err)
		s.record(r, site, audit.Event{Kind: "site_password", Method: "password", Result: "failure", Reason: reason})
		siteError(w, site, path, status, "人机验证", message)
		return
	}
	session := randomValue()
	password := r.PostForm.Get("password")
	passwordID, maxAge, err := s.db.OpenPasswordSessionWithLifetime(r.Context(), site.ID, password, digest(session))
	event := audit.Event{Kind: "site_password", Method: "password", Result: "failure"}
	switch {
	case err == nil:
		event.Result = "success"
		event.SessionRef = accesslog.SessionRef(session)
		event.PasswordID = passwordID
		s.record(r, site, event)
		cookie(w, site.PublicURL, sessionCookie, session, "/", maxAge)
		redirectToSite(w, r, site, path)
	case errors.Is(err, store.ErrSitePasswordInvalid):
		event.Reason = "invalid_password"
		event.Attempt = password
		s.record(r, site, event)
		state.notice = "invalid_password"
		s.loginForm(w, r, site, path, state)
	case errors.Is(err, store.ErrSitePasswordExpired):
		event.Reason = "password_expired"
		s.record(r, site, event)
		state.notice = "password_expired"
		s.loginForm(w, r, site, path, state)
	case errors.Is(err, store.ErrSitePasswordDisabled):
		event.Reason = "password_disabled"
		s.record(r, site, event)
		state.notice = "password_disabled"
		s.loginForm(w, r, site, path, state)
	case errors.Is(err, store.ErrPasswordAuthOff):
		event.Reason = "method_disabled"
		s.record(r, site, event)
		visitor.Error(w, site, 403, "独立密码登录已关闭", "请重新打开站点，选择可用的登录方式。")
	default:
		unavailable(w, site, err)
	}
}

func (s *Service) record(r *http.Request, site store.Site, event audit.Event) {
	event.SiteID = site.ID
	event.Site = site.Domain
	if s.db.Store != nil {
		audit.Write(s.db.DB, r, event)
	}
}

// Access decisions and authentication events have separate lifecycles. No
// request body, parsed form or header is consulted to produce an access event.
func (s *Service) recordAccess(r *http.Request, site store.Site, event audit.Event) {
	switch site.AccessLogMode {
	case "detailed":
		// The gateway's own login routes have already been dispatched. Other
		// paths, including upstream routes under /_gateway/, are site requests.
		event.RequestMethod = r.Method
		event.RequestPath = r.URL.EscapedPath()
		event.RequestQuery = r.URL.RawQuery
	case "brief":
	default:
		return
	}
	event.Kind = "site_access"
	s.record(r, site, event)
}
