package console

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/turnstile"
)

type console struct {
	store         *store.Store
	renderer      *Renderer
	domain        string
	origin        string
	external      *ExternalLogin
	nodes         NodeOptions
	controlAction *atomic.Bool
}

type nodeManager interface {
	LastSeen(int64) (time.Time, bool)
	UpgradeStatus(int64) nodelink.UpgradeStatus
	RequestUpgrade(int64, ...func() error) error
	RequestRestart(int64, ...func() error) error
}

type NodeOptions struct {
	Manager          nodeManager
	Version          string
	ControlSiteIssue string
	RestartControl   func()
	StagedUpdate     func() (path, checksum string, err error)
	ApplyUpdate      func(ctx context.Context, checksum string) error
}

func New(s *store.Store, publicURL string, providers []ExternalProvider, nodes ...NodeOptions) (http.Handler, error) {
	origin, err := url.Parse(publicURL)
	if err != nil || origin.Hostname() == "" {
		return nil, errors.New("invalid control origin")
	}
	external, err := NewExternalLogin(publicURL, providers)
	if err != nil {
		return nil, err
	}
	renderer, err := NewRenderer()
	if err != nil {
		return nil, err
	}
	c := console{
		store: s, renderer: renderer, external: external, origin: publicURL,
		domain:        strings.ToLower(strings.TrimSuffix(origin.Hostname(), ".")),
		controlAction: new(atomic.Bool),
	}
	mux := http.NewServeMux()
	if len(nodes) > 0 {
		c.nodes = nodes[0]
	}
	c.registerNodes(mux)
	c.registerL4(mux)
	c.registerSystem(mux)
	if err := c.registerPasskeys(mux, publicURL); err != nil {
		return nil, err
	}
	c.registerExternal(mux)
	c.registerExternalApps(mux)
	c.registerAudit(mux)
	c.registerAccessLogs(mux)
	c.registerL4Logs(mux)
	c.registerGroups(mux)
	c.registerCertificates(mux)
	mux.HandleFunc("GET /audit/cleanup", c.authorized(true, c.auditCleanup))
	mux.HandleFunc("GET /assets/console.css", renderer.Styles)
	mux.HandleFunc("GET /assets/console.js", renderer.ConsoleScript)
	mux.HandleFunc("GET /assets/site-editor.js", renderer.SiteScript)
	mux.HandleFunc("GET /assets/password-actions.js", renderer.PasswordScript)
	mux.HandleFunc("GET /login", c.login)
	mux.HandleFunc("POST /login", checkedForm(c.login))
	mux.HandleFunc("POST /logout", checkedForm(c.logout))
	mux.HandleFunc("GET /{$}", c.authorized(false, c.home))
	mux.HandleFunc("GET /profile", c.authorized(false, c.profile))
	mux.HandleFunc("POST /profile", audit.Manage(s.DB, "console", "user.profile", checkedForm(c.authorized(false, c.saveProfile))))
	mux.HandleFunc("POST /profile/nickname", audit.Manage(s.DB, "console", "user.nickname", checkedForm(c.authorized(false, c.saveProfileNickname))))
	mux.HandleFunc("POST /profile/emails", audit.Manage(s.DB, "console", "user.emails", checkedForm(c.authorized(false, c.saveProfileEmails))))
	mux.HandleFunc("GET /sites", c.authorized(true, c.sites))
	mux.HandleFunc("GET /sites/new", c.authorized(true, c.siteForm))
	mux.HandleFunc("GET /sites/{id}/copy", c.authorized(true, c.siteForm))
	mux.HandleFunc("GET /sites/{id}/edit", c.authorized(true, c.siteForm))
	mux.HandleFunc("POST /sites", c.managed("site.create", c.siteForm))
	mux.HandleFunc("POST /sites/{id}", c.managed("site.update", c.siteForm))
	mux.HandleFunc("POST /sites/{id}/delete", c.managed("site.delete", c.deleteSite))
	mux.HandleFunc("POST /sites/{id}/identity-key/reveal", c.managed("site.identity_key.reveal", c.revealIdentityKey))
	mux.HandleFunc("POST /sites/{id}/passwords", c.managed("password.create", c.createPassword))
	mux.HandleFunc("POST /sites/{id}/passwords/{password}", c.managed("password.update", c.editPassword))
	mux.HandleFunc("POST /sites/{id}/passwords/{password}/reveal", c.managed("password.reveal", c.revealPassword))
	mux.HandleFunc("GET /users", c.authorized(true, c.users))
	mux.HandleFunc("GET /users/new", c.authorized(true, c.userForm))
	mux.HandleFunc("GET /users/{id}/edit", c.authorized(true, c.userForm))
	mux.HandleFunc("POST /users", c.managed("user.create", c.userForm))
	mux.HandleFunc("POST /users/{id}", c.managed("user.update", c.userForm))
	mux.HandleFunc("GET /users/{id}/delete", c.authorized(true, c.deleteUser))
	mux.HandleFunc("POST /users/{id}/delete", c.managed("user.delete", c.deleteUser))
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/assets/console.css" {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})), nil
}

const csrfCookie = "hg_console_csrf"

func csrfValue(r *http.Request) string {
	c, err := r.Cookie(csrfCookie)
	if err != nil {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 {
		return ""
	}
	return c.Value
}

func checkForm(w http.ResponseWriter, r *http.Request) bool {
	return checkFormLimit(w, r, 256<<10)
}

func checkFormLimit(w http.ResponseWriter, r *http.Request, limit int64) bool {
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/x-www-form-urlencoded" {
		http.Error(w, "表单格式错误", 415)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err = r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "表单内容超过大小限制。", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "无法读取表单", 400)
		return false
	}
	expected := csrfValue(r)
	if expected == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(r.PostForm.Get("csrf_token"))) != 1 {
		http.Error(w, "表单验证失败，请刷新页面后重试。", 403)
		return false
	}
	return true
}

func (c console) render(w http.ResponseWriter, r *http.Request, status int, page string, data map[string]any) {
	token := csrfValue(r)
	if token == "" {
		var buf [32]byte
		rand.Read(buf[:])
		token = base64.RawURLEncoding.EncodeToString(buf[:])
		http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: token, Path: "/", Secure: r.TLS != nil, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	data["csrf_token"] = token
	if page == "login.html" && c.store.DB != nil {
		f, err := c.store.Filing(r.Context())
		if err != nil {
			dbFailure(w, err)
			return
		}
		data["filing"], data["icp_portal"], data["police_url"] = f, store.ICPPortal, f.PoliceURL()
	}
	if page == "login.html" || page == "register.html" {
		settings, err := turnstile.Load(r.Context(), c.store.DB)
		if err != nil {
			dbFailure(w, err)
			return
		}
		action := turnstile.Login
		if page == "register.html" {
			action = turnstile.Registration
		}
		settings.Widget(action, data)
	}
	switch page {
	case "site.html", "control-site.html", "sites.html", "password.html":
		data["section"] = "sites"
	case "audit.html":
		data["section"] = "audit"
	case "user.html", "users.html":
		data["section"] = "users"
	case "profile.html":
		data["section"] = "profile"
	}
	if r.Method == http.MethodGet && status == http.StatusOK {
		switch page {
		case "sites.html", "users.html", "external-app.html":
			if r.URL.Query().Get("saved") == "1" {
				data["notice"] = map[string]string{"sites.html": "站点设置已保存。", "users.html": "用户信息已保存。", "external-app.html": "应用设置已保存。"}[page]
			}
		case "site.html", "site-group.html":
			switch r.URL.Query().Get("saved") {
			case "site":
				data["password_notice"] = "设置已保存，可以管理独立密码了。"
			case "password":
				data["password_notice"] = "独立密码已保存。"
			}
		}
	}
	if err := c.renderer.Render(w, status, page, data); err != nil {
		log.Printf("render %s: %v", page, err)
		http.Error(w, "无法显示页面", 500)
	}
}

// Keep return targets to known read-only pages. In particular, do not accept
// launch/redirect endpoints, escaped paths, network-path references or POSTs.
var consoleReturn = regexp.MustCompile(`^/(sites(/new|/[0-9]+/(edit|copy|https))?|pki/(ca|client|trust|server)(/(new|[0-9]+))?|l4(/features)?|certificates(/issuances|(/(providers|domains))?(/(new|[0-9]+))?)|(site-groups|user-groups)(/new|/[0-9]+/edit)?|access-logs(/cleanup)?|l4-logs|users(/new|/[0-9]+/edit)?|nodes(/[0-9]+/(install|proxy-config|fallback|settings))?|audit(/cleanup)?|profile|apps(/[A-Za-z0-9_-]+)?|system(/(registration|sessions|invitations|filing|proxy|captcha|mail|misc))?)$`)

func continuation(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() || u.Host != "" || strings.ContainsAny(raw, "#\\") ||
		(u.EscapedPath() != "/oidc/authorize" && !consoleReturn.MatchString(u.EscapedPath())) {
		return "", false
	}
	return u.RequestURI(), true
}

func (c console) login(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("continue")
	if r.Method == http.MethodPost {
		next = r.PostForm.Get("continue")
	}
	next, ok := continuation(next)
	if !ok {
		http.Error(w, "无效的登录返回地址", 400)
		return
	}
	data := map[string]any{"title": "登录", "continue_path": next, "external_providers": c.external.loginOptions(), "control_origin": c.origin}
	if r.Method == http.MethodGet && r.URL.Query().Get("expired") == "1" {
		data["error"] = "登录已过期，本次操作没有保存。请重新登录后再试。"
	}
	data["register_url"] = registerURL(next)
	data["registered"] = r.Method == http.MethodGet && r.URL.Query().Get("registered") == "1"
	destination := next
	if destination == "" {
		destination = "/"
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if next != "" && r.URL.Query().Get("reauth") == "1" {
			c.render(w, r, 200, "login.html", data)
			return
		}
		_, _, err := c.store.ControlSession(r.Context(), r)
		if err == nil {
			http.Redirect(w, r, destination, 303)
			return
		}
		if !errors.Is(err, sql.ErrNoRows) {
			dbFailure(w, err)
			return
		}
		c.render(w, r, 200, "login.html", data)
		return
	}
	username, password := r.PostForm.Get("username"), r.PostForm.Get("password")
	if !c.checkCaptcha(w, r, turnstile.Login, "account", username) {
		return
	}
	data["username"] = username
	_, session, err := c.store.LoginRequest(r, username, password)
	if errors.Is(err, store.ErrCredentials) {
		data["error"] = "用户名或密码不正确。"
		c.render(w, r, 401, "login.html", data)
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	setControlCookie(w, r, session)
	http.Redirect(w, r, destination, 303)
}

func setControlCookie(w http.ResponseWriter, r *http.Request, session store.IssuedSession) {
	http.SetCookie(w, &http.Cookie{Name: store.ControlCookie, Value: session.Token, Path: "/", Secure: r.TLS != nil, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: session.MaxAge})
}

func (c console) logout(w http.ResponseWriter, r *http.Request) {
	_, id, err := c.store.ControlSession(r.Context(), r)
	if err == nil {
		_, err = c.store.DB.ExecContext(r.Context(), "DELETE FROM control_sessions WHERE id=$1", id)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		dbFailure(w, err)
		return
	}
	for _, name := range []string{store.ControlCookie, csrfCookie} {
		http.SetCookie(w, &http.Cookie{Name: name, Path: "/", MaxAge: -1, Secure: r.TLS != nil, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	http.Redirect(w, r, "/login", 303)
}

type userHandler func(http.ResponseWriter, *http.Request, store.User)

func checkedForm(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if checkForm(w, r) {
			next(w, r)
		}
	}
}

func (c console) managed(operation string, next userHandler) http.HandlerFunc {
	return audit.Manage(c.store.DB, "console", operation, checkedForm(c.authorized(true, next)))
}

// A percent-encoded listener snapshot can exceed the ordinary console form
// limit. Leave the smaller limit in place for all other management actions.
func (c console) managedLarge(operation string, next userHandler) http.HandlerFunc {
	handler := c.authorized(true, next)
	return audit.Manage(c.store.DB, "console", operation, func(w http.ResponseWriter, r *http.Request) {
		if checkFormLimit(w, r, 4<<20) {
			handler(w, r)
		}
	})
}

func (c console) authorized(admin bool, next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, session, err := c.store.ControlSession(r.Context(), r)
		if errors.Is(err, sql.ErrNoRows) {
			audit.ManagementFailed(r, "login_required")
			target := "/login"
			if r.Method == http.MethodGet {
				if next, ok := continuation(r.URL.RequestURI()); ok {
					target += "?" + url.Values{"continue": {next}}.Encode()
				}
			} else if r.Method == http.MethodPost {
				target += "?expired=1"
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		if err != nil {
			dbFailure(w, err)
			return
		}
		audit.ManagementActor(r, user.ID, user.Username)
		if admin && user.Role != "admin" {
			audit.ManagementFailed(r, "admin_required")
			http.Error(w, "仅管理员可访问", 403)
			return
		}
		next(w, r.WithContext(store.WithControlSession(r.Context(), session)), user)
	}
}

func dbFailure(w http.ResponseWriter, err error) {
	log.Printf("console database operation failed: %T", err)
	http.Error(w, "数据库暂时不可用", 503)
}

func (c console) home(w http.ResponseWriter, r *http.Request, u store.User) {
	home := "/profile"
	if u.Role == "admin" {
		home = "/sites"
	}
	http.Redirect(w, r, home, 303)
}

func (c console) profile(w http.ResponseWriter, r *http.Request, u store.User) {
	c.renderProfile(w, r, u, http.StatusOK, "", map[string]any{
		"profile_saved": r.URL.Query().Get("saved") == "1",
		"passkey_saved": r.URL.Query().Get("added") == "1",
	})
}

func (c console) renderProfile(w http.ResponseWriter, r *http.Request, u store.User, status int, message string, overrides map[string]any) {
	keys, err := c.passkeyRows(r.Context(), u.ID)
	if err != nil {
		dbFailure(w, err)
		return
	}
	providers, err := c.external.profileOptions(r.Context(), c.store, u.ID)
	if err != nil {
		dbFailure(w, err)
		return
	}
	data := map[string]any{
		"title": "我的账户", "user": u, "error": message,
		"user_emails": u.Emails, "primary_email": u.PrimaryEmail, "email_lines": secondaryEmailLines(u),
		"passkeys": keys, "control_origin": c.origin, "external_providers": providers,
	}
	for k, v := range overrides {
		data[k] = v
	}
	c.render(w, r, status, "profile.html", data)
}

func (c console) sites(w http.ResponseWriter, r *http.Request, u store.User) {
	sites, err := c.store.Sites(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	nodes, err := c.store.GatewayNodes(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	names := make(map[int64]string, len(nodes))
	for _, node := range nodes {
		names[node.ID] = node.Name
	}
	d, err := c.permissionDirectory(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	rows := siteRows(sites)
	if c.store.Certificates != nil {
		bindings, err := c.store.Certificates.SiteBindings(r.Context())
		if err != nil {
			dbFailure(w, err)
			return
		}
		bySite := siteHTTPSMap(bindings)
		for i := range rows {
			rows[i].HTTPS = bySite[rows[i].ID]
		}
	}
	for i := range rows {
		d.describe(&rows[i])
		for _, id := range rows[i].NodeIDs {
			rows[i].NodeNames = append(rows[i].NodeNames, names[id])
		}
	}
	c.render(w, r, 200, "sites.html", map[string]any{"title": "网站管理", "user": u, "sites": rows, "nodes": nodes, "users": d.users, "user_groups": d.groups, "site_groups": d.sites, "selected_group": optionalGroupFilter(r)})
}

func optionalGroupFilter(r *http.Request) int64 {
	id, err := strconv.ParseInt(r.URL.Query().Get("group"), 10, 64)
	if err != nil {
		return 0
	}
	return id
}

type siteRow struct {
	store.Site
	HTTPS                                 store.SiteHTTPS
	HostLabel                             string
	NodeNames                             []string
	AuditURL                              string
	GroupName, Accounts, GroupIDs, Access string
	NoPassword                            bool
	Local, Inherited                      grantSummary
}

func siteRows(sites []store.Site) []siteRow {
	rows := make([]siteRow, 0, len(sites))
	for _, site := range sites {
		if site.IsControl {
			rows = append(rows, siteRow{Site: site, HostLabel: "本机控制面", Local: permissionDirectory{}.siteSummary(site), AuditURL: fmt.Sprintf("/audit?site_id=%d", site.ID)})
			continue
		}
		var host string
		switch site.UpstreamHostMode {
		case "custom":
			host = site.UpstreamHost
		case "request":
			host = "跟随请求域名"
		case "request_no_port":
			host = "跟随请求域名（无端口）"
		default:
			upstream, err := url.Parse(site.UpstreamURL)
			if err == nil {
				host = upstream.Host
				if site.UpstreamHostMode == "upstream_no_port" {
					host = store.HostWithoutPort(host)
				}
			}
		}
		rows = append(rows, siteRow{Site: site, HostLabel: host, Local: permissionDirectory{}.siteSummary(site), AuditURL: "/audit?site=" + url.QueryEscape(site.Domain)})
	}
	return rows
}

func (c console) users(w http.ResponseWriter, r *http.Request, u store.User) {
	users, err := c.store.ManagedUsers(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	groups, err := c.store.UserGroups(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	c.render(w, r, 200, "users.html", map[string]any{"title": "用户管理", "user": u, "users": users, "user_groups": groups})
}

// An absent path parameter identifies a create form; an explicit zero or malformed ID never does.
func formID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	raw := r.PathValue("id")
	if raw == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1 {
		http.NotFound(w, r)
		return 0, false
	}
	return n, true
}

func formResult(err error) (status int, message string) {
	if errors.Is(err, store.ErrImmutableUsername) {
		return 400, "用户名创建后不可修改。"
	}
	if errors.Is(err, store.ErrPrimaryRequired) {
		return 400, "设置其他邮箱时，请同时指定主邮箱。"
	}
	if errors.Is(err, store.ErrBadInput) {
		return http.StatusBadRequest, err.Error()
	}
	if errors.Is(err, store.ErrInvalidEmail) {
		return 400, "请输入有效的邮箱地址，每行一个。"
	}
	if errors.Is(err, store.ErrEmailInUse) {
		return 409, "邮箱已被其他账户使用。"
	}
	if errors.Is(err, store.ErrLastAdmin) {
		return 409, "至少需要一名启用的管理员。"
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			if strings.Contains(pg.ConstraintName, "group") {
				return 409, "组名称已被占用。"
			}
			return 409, "用户名或站点域名已被占用。"
		case "23503":
			return 400, "选中的用户或站点已不存在。"
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return 404, "记录不存在。"
	}
	log.Printf("console database operation failed: %T", err)
	return 503, "数据库暂时不可用。"
}

func (c console) userForm(w http.ResponseWriter, r *http.Request, current store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	action := "/users"
	title := "新建用户"
	if id > 0 {
		action = fmt.Sprintf("/users/%d", id)
		title = "编辑用户"
	}
	account := store.ManagedUser{User: store.User{ID: id, Enabled: true, Role: "user"}}
	emailLines := ""
	status := 200
	msg := ""
	if r.Method == http.MethodPost {
		account.Username = r.PostForm.Get("username")
		account.Nickname = r.PostForm.Get("nickname")
		account.AdminNote = r.PostForm.Get("admin_note")
		account.PrimaryEmail = r.PostForm.Get("primary_email")
		account.Role = r.PostForm.Get("role")
		account.Enabled = r.PostForm.Has("enabled")
		if r.PostForm.Has("user_groups_present") {
			var err error
			account.UserGroupIDs, err = selectedIDs(r.PostForm, "user_group_ids")
			if err != nil {
				status, msg = formResult(err)
			}
		}
		if r.PostForm.Has("emails") {
			emailLines = r.PostForm.Get("emails")
			account.Emails = submittedEmails(emailLines)
		}
		hash := ""
		if !store.ValidUser(account.User) {
			status, msg = 400, "用户名或角色无效。"
		} else if password := r.PostForm.Get("password"); password != "" || id == 0 {
			var err error
			hash, err = store.HashPassword(password)
			if err != nil {
				status, msg = 400, "密码长度须为 8 至 72 字节。"
			}
		}
		if msg == "" {
			_, err := c.store.SaveManagedUser(r.Context(), account.User, hash, optionalField(r, "nickname"), optionalField(r, "primary_email"), optionalField(r, "admin_note"))
			if err == nil {
				http.Redirect(w, r, "/users?saved=1", http.StatusSeeOther)
				return
			}
			status, msg = formResult(err)
		}
	} else if id > 0 {
		var err error
		account, err = c.store.ManagedUserByID(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			dbFailure(w, err)
			return
		}
		emailLines = secondaryEmailLines(account.User)
	}
	groups, err := c.store.UserGroups(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	c.render(w, r, status, "user.html", map[string]any{"user_groups": groups, "title": title, "user": current, "account": account, "action": action, "error": msg, "primary_email": account.PrimaryEmail, "email_lines": emailLines})
}

func submittedAliases(form url.Values) []string {
	if !form.Has("aliases") {
		return nil
	}
	// Empty text explicitly clears aliases. Older forms can omit the field.
	aliases := []string{}
	for line := range strings.SplitSeq(form.Get("aliases"), "\n") {
		if origin := strings.TrimSpace(line); origin != "" {
			aliases = append(aliases, origin)
		}
	}
	return aliases
}

func submittedSite(form url.Values, id int64) (store.Site, error) {
	v := store.Site{ID: id, Name: form.Get("name"), PublicURL: form.Get("public_url"), UpstreamURL: form.Get("upstream_url"), UpstreamHostMode: form.Get("upstream_host_mode"), UpstreamHost: form.Get("upstream_host"), Policy: form.Get("policy"), Enabled: form.Has("enabled"), InsecureSkipVerify: form.Has("insecure_skip_verify")}
	v.PathAllowlist, v.PathAllowlistSet = form.Get("path_allowlist"), form.Has("path_allowlist")
	if form.Has("copy_source_id") {
		source, err := strconv.ParseInt(form.Get("copy_source_id"), 10, 64)
		if err != nil || id != 0 || source < 1 {
			return v, errors.New("请选择有效的复制来源。")
		}
		ids, err := selectedIDs(form, "copy_password_ids")
		if err != nil {
			return v, err
		}
		v.Copy = &store.SiteCopy{SourceID: source, PasswordIDs: ids, Access: form.Has("copy_access"), IdentityKey: form.Has("copy_key")}
	}
	v.AccessLogMode = form.Get("access_log_mode")
	v.RequestLogMode = form.Get("request_log_mode")
	if form.Has("site_group_id") {
		groupID, err := strconv.ParseInt(form.Get("site_group_id"), 10, 64)
		if err != nil || groupID < 0 {
			return v, errors.New("请选择有效的网站组。")
		}
		v.SiteGroupID, v.SiteGroupSet = groupID, true
	}
	if form.Has("node_ids_present") {
		v.NodeIDs = []int64{}
		for _, raw := range form["node_ids"] {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id < 1 {
				return v, errors.New("分配的网关节点无效。")
			}
			v.NodeIDs = append(v.NodeIDs, id)
		}
	}
	readIdentityHeaderForm(form, &v)
	v.Aliases = submittedAliases(form)
	cacheErr := readCachePolicyForm(form, &v)
	switch form.Get("visibility") {
	case "public":
		v.Policy = "public"
		return v, cacheErr
	case "private":
		v.UserAuth, v.PasswordAuth = form.Has("user_auth"), form.Has("password_auth")
		if !v.UserAuth && !v.PasswordAuth {
			return v, errors.New("请选择至少一种访问方式。")
		}
		if v.Policy != "authenticated" && v.Policy != "allowlist" {
			return v, errors.New("请选择有效的用户范围。")
		}
	case "":
		// A form opened before the permissions update used only policy.
		v.UserAuth = v.Policy != "public"
	default:
		return v, errors.New("请选择公开或非公开。")
	}
	if !v.UserAuth || v.Policy == "authenticated" {
		return v, cacheErr
	}
	// An editable list with no checked users is an explicit revocation.
	if form.Has("allowed_user_groups_present") {
		ids, err := selectedIDs(form, "allowed_user_group_ids")
		if err != nil {
			return v, err
		}
		v.AllowedUserGroupIDs = ids
	}
	v.AllowedUserIDs = []int64{}
	for _, raw := range form["allowed_user_ids"] {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			return v, errors.New("授权名单包含无效用户。")
		}
		v.AllowedUserIDs = append(v.AllowedUserIDs, n)
	}
	return v, cacheErr
}

func (c console) editorSite(w http.ResponseWriter, r *http.Request, id int64, copying bool) (store.Site, bool) {
	stored, err := c.store.SiteForEdit(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) || (copying && stored.IsControl) {
		http.NotFound(w, r)
		return store.Site{}, false
	}
	if err != nil {
		dbFailure(w, err)
		return store.Site{}, false
	}
	return stored, true
}

func (c console) siteForm(w http.ResponseWriter, r *http.Request, current store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	openCopy := strings.HasSuffix(r.URL.Path, "/copy")
	action := "/sites"
	title := "新建站点"
	var stored store.Site
	if id > 0 {
		stored, ok = c.editorSite(w, r, id, openCopy)
		if !ok {
			return
		}
		if stored.IsControl {
			c.controlSiteForm(w, r, current, stored)
			return
		}
		action = fmt.Sprintf("/sites/%d", id)
		title = "编辑站点"
	}
	v := store.Site{ID: id, Enabled: true, UserAuth: true, Policy: "allowlist", UpstreamHostMode: "upstream", AccessLogMode: "off", RequestLogMode: "basic", NodeIDs: []int64{store.SelfNodeID}}
	status := 200
	msg, field := "", ""
	if r.Method == http.MethodPost {
		var err error
		v, err = submittedSite(r.PostForm, id)
		normalized := v
		if err == nil {
			err = normalized.Normalize(c.domain)
		}
		if err != nil {
			status = http.StatusBadRequest
			msg, field = siteValidationError(err)
		} else {
			var saved store.Site
			saved, err = c.store.SaveSite(r.Context(), normalized)
			if err == nil {
				if (id == 0 || r.PostForm.Get("after_save") == "passwords") && normalized.PasswordAuth && normalized.Policy != "public" {
					http.Redirect(w, r, fmt.Sprintf("/sites/%d/edit?saved=site#passwords", saved.ID), http.StatusSeeOther)
					return
				}
				http.Redirect(w, r, "/sites?saved=1", http.StatusSeeOther)
				return
			}
			status, msg = formResult(err)
		}
		if v.IdentityHeaderKey != "" {
			msg += " 请在再次保存前重新填写加密密钥。"
			v.IdentityHeaderKey = ""
			if v.Copy != nil {
				v.Copy.IdentityKey = false
			}
			if id == 0 && v.IdentityHeaders != nil && v.IdentityHeaders.Enabled {
				v.IdentityHeaders.Enabled = false
				msg += " 为避免发送明文，身份传递已关闭，请在填写密钥后重新启用。"
			}
		}
	}
	privatePolicy := v.Policy
	if v.Copy != nil {
		id = v.Copy.SourceID
		stored, ok = c.editorSite(w, r, id, true)
		if !ok {
			return
		}
	}
	copying := openCopy || v.Copy != nil
	var copyKeyAvailable bool
	var copyPathAllowlist string
	var copyCachePolicy *store.CachePolicy
	if id > 0 {
		copyKeyAvailable = stored.IdentityHeaders != nil && stored.IdentityHeaders.HasKey
		if r.Method != http.MethodPost {
			v = stored
		} else if v.IdentityHeaders == nil {
			v.IdentityHeaders = stored.IdentityHeaders
		} else if stored.IdentityHeaders != nil {
			v.IdentityHeaders.HasKey = stored.IdentityHeaders.HasKey
		}
		if v.Copy != nil && !v.Copy.Access {
			stored = store.Site{Policy: "allowlist", UserAuth: true}
		}
		// Only populate inactive controls on the editor copy. Validation errors
		// must preserve explicit changes (including an empty active list).
		privatePolicy = v.Policy
		if v.Policy == "public" {
			privatePolicy, v.UserAuth, v.PasswordAuth = stored.PrivateAccess()
		} else if !v.UserAuth {
			privatePolicy, _, _ = stored.PrivateAccess()
			v.Policy = privatePolicy
		}
		if v.AllowedUserGroupIDs == nil {
			v.AllowedUserGroupIDs = stored.AllowedUserGroupIDs
		}
		if !v.SiteGroupSet {
			v.SiteGroupID = stored.SiteGroupID
		}
		if v.RequestLogMode == "" {
			v.RequestLogMode = stored.RequestLogMode
		}
		if !copying && !v.PathAllowlistSet {
			v.PathAllowlist = stored.PathAllowlist
		}
		if !copying && v.CachePolicy == nil {
			v.CachePolicy = stored.CachePolicy
		}
		if v.AllowedUserIDs == nil {
			v.AllowedUserIDs = stored.AllowedUserIDs
		}
		if v.Aliases == nil {
			v.Aliases = stored.Aliases
		}
		if v.NodeIDs == nil {
			v.NodeIDs = stored.NodeIDs
		}
		if v.AccessLogMode == "" {
			v.AccessLogMode = stored.AccessLogMode
		}
	} else if v.Policy == "public" {
		privatePolicy, v.UserAuth = "allowlist", true
	}
	if copying {
		v.ID = 0
		action, title = "/sites", "复制新建站点"
		if openCopy {
			// A new origin must not inherit anonymous access by default.
			copyPathAllowlist = v.PathAllowlist
			v.PathAllowlist, v.PathAllowlistSet = "", false
			copyCachePolicy, v.CachePolicy = v.CachePolicy, nil
			v.Name += "（副本）"
			v.Copy = &store.SiteCopy{SourceID: id, Access: true, IdentityKey: copyKeyAvailable}
		}
		v.ActivePasswordCount = 0
		if v.IdentityHeaders != nil {
			v.IdentityHeaders.HasKey = false
			if v.Copy.IdentityKey && !copyKeyAvailable {
				v.Copy.IdentityKey = false
				v.IdentityHeaders.Enabled = false
				msg += " 原密钥不可用，已关闭身份传递。"
			}
		}
	}
	if v.IdentityHeaders == nil {
		defaults := store.DefaultIdentityHeaders()
		v.IdentityHeaders = &defaults
	}
	nodes, err := c.store.GatewayNodes(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	d, err := c.permissionDirectory(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	var passwords []passwordRow
	if id > 0 {
		items, err := c.store.SitePasswords(r.Context(), id)
		if err != nil {
			dbFailure(w, err)
			return
		}
		passwords = passwordRows(items)
		if openCopy {
			for _, p := range passwords {
				v.Copy.PasswordIDs = append(v.Copy.PasswordIDs, p.ID)
			}
		}
	}
	c.render(w, r, status, "site.html", map[string]any{
		"title": title, "user": current, "site": v, "nodes": nodes, "aliases": strings.Join(v.Aliases, "\n"),
		"users": d.users, "site_groups": d.siteGroupRows(nil), "user_groups": d.groups,
		"copying": copying, "open_copy": openCopy, "copy_key_available": copyKeyAvailable, "copy_path_allowlist": copyPathAllowlist,
		"copy_cache_policy": copyCachePolicy,
		"passwords":         passwords, "action": action, "error": msg, "error_field": field,
		"private_policy": privatePolicy, "identity_fields": identityHeaderFields(v.IdentityHeaders),
	})
}

func (c console) deleteSite(w http.ResponseWriter, r *http.Request, _ store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	if err := c.store.DeleteSite(r.Context(), id); err != nil {
		status, msg := formResult(err)
		http.Error(w, msg, status)
		return
	}
	http.Redirect(w, r, "/sites", 303)
}
