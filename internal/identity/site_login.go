package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/visitor"
)

const loginPath = "/_gateway/login"
const accountPath = loginPath + "/account"
const siteCSRF = "hg_site_csrf"

func returnPath(raw string) string {
	u, err := url.ParseRequestURI(raw)
	if err != nil || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || u.IsAbs() ||
		strings.Contains(u.Path, "\\") || strings.ContainsAny(u.Path, "\r\n") || strings.HasPrefix(u.Path, "/_gateway/") {
		return "/"
	}
	return u.RequestURI()
}

func loginURL(path, dest string) string {
	return path + "?" + url.Values{"return": {returnPath(dest)}}.Encode()
}

func siteError(w http.ResponseWriter, site store.Site, path string, status int, title, message string) {
	values := map[string]any{"title": title, "message": message}
	if site.PasswordAuth {
		values["retry_url"] = loginURL(loginPath, path)
		values["retry_label"] = "使用独立密码登录"
	}
	visitor.Page(w, status, values)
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

func (s *Service) loginForm(w http.ResponseWriter, r *http.Request, site store.Site, path string, status int, message string) {
	browser := siteBrowser(r)
	if browser == "" {
		browser = randomValue()
	}
	cookie(w, siteCSRF, browser, loginPath, 600)
	data := map[string]any{"title": "登录 " + site.Name, "return_path": path, "csrf_token": s.formToken(browser, site, path),
		"password_form": site.PasswordAuth, "message": message}
	if site.UserAuth {
		data["account_url"] = loginURL(accountPath, path)
	}
	visitor.Page(w, status, data)
}

// On password-enabled sites the visitor can authenticate without ever contacting the OP.
func (s *Service) siteLogin(w http.ResponseWriter, r *http.Request, site store.Site) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if site.Policy == "public" {
		http.Redirect(w, r, site.PublicURL+"/", http.StatusSeeOther)
		return
	}
	origin, _ := url.Parse(site.PublicURL)
	if !strings.EqualFold(origin.Host, r.Host) {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, site.PublicURL+loginURL(loginPath, r.URL.Query().Get("return")), http.StatusSeeOther)
			return
		}
		visitor.Error(w, 403, "登录地址不正确", "请从站点的访问地址重新登录。")
		return
	}
	path := returnPath(r.URL.Query().Get("return"))
	if r.URL.Path == accountPath {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			visitor.Error(w, 405, "请求方式不支持", "请重新打开站点。")
			return
		}
		if !site.UserAuth {
			siteError(w, site, path, 403, "账户登录已关闭", "此站点尚未启用账户登录。")
			return
		}
		s.begin(w, r, site, path)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if !site.PasswordAuth && site.UserAuth {
			s.begin(w, r, site, path)
			return
		}
		if !site.PasswordAuth {
			visitor.Error(w, 403, "站点无法登录", "此站点没有已启用的登录方式。")
			return
		}
		s.loginForm(w, r, site, path, http.StatusOK, "")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		visitor.Error(w, 405, "请求方式不支持", "请使用站点登录表单。")
		return
	}
	if !site.PasswordAuth {
		visitor.Error(w, 403, "独立密码登录已关闭", "请重新打开站点，选择可用的登录方式。")
		return
	}
	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		visitor.Error(w, 403, "登录请求无效", "请在本站打开登录页后再试。")
		return
	}
	content, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || content != "application/x-www-form-urlencoded" {
		visitor.Error(w, 415, "表单格式错误", "请使用站点登录表单。")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err = r.ParseForm(); err != nil {
		visitor.Error(w, 400, "无法读取登录表单", "请重新打开站点登录页。")
		return
	}
	path = returnPath(r.PostForm.Get("return"))
	browser := siteBrowser(r)
	if browser == "" || !hmac.Equal([]byte(s.formToken(browser, site, path)), []byte(r.PostForm.Get("csrf_token"))) {
		siteError(w, site, path, 403, "登录表单已失效", "请重新打开登录页后再试。")
		return
	}
	session := randomValue()
	password := r.PostForm.Get("password")
	passwordID, err := s.db.OpenPasswordSession(r.Context(), site.ID, password, digest(session))
	event := audit.Event{Kind: "site_password", Method: "password", Result: "failure"}
	switch {
	case err == nil:
		event.Result = "success"
		event.PasswordID = passwordID
		s.record(r, site, event)
		cookie(w, sessionCookie, session, "/", int(store.SessionLifetime.Seconds()))
		http.Redirect(w, r, site.PublicURL+path, http.StatusSeeOther)
	case errors.Is(err, store.ErrSitePasswordInvalid):
		event.Reason = "invalid_password"
		event.Attempt = password
		s.record(r, site, event)
		s.loginForm(w, r, site, path, 401, "独立密码错误，请重新输入。")
	case errors.Is(err, store.ErrSitePasswordExpired):
		event.Reason = "password_expired"
		s.record(r, site, event)
		s.loginForm(w, r, site, path, 403, "这个独立密码已过期，请使用其他密码或联系管理员。")
	case errors.Is(err, store.ErrSitePasswordDisabled):
		event.Reason = "password_disabled"
		s.record(r, site, event)
		s.loginForm(w, r, site, path, 403, "这个独立密码已停用，请使用其他密码或联系管理员。")
	case errors.Is(err, store.ErrPasswordAuthOff):
		event.Reason = "method_disabled"
		s.record(r, site, event)
		visitor.Error(w, 403, "独立密码登录已关闭", "请重新打开站点，选择可用的登录方式。")
	default:
		unavailable(w, err)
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
