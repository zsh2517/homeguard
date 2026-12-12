package console

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

func (c console) registerExternalApps(mux *http.ServeMux) {
	mux.HandleFunc("GET /apps", c.authorized(false, c.externalApps))
	mux.HandleFunc("GET /apps/{clientID}/launch", c.authorized(false, c.launchExternalApp))
	mux.HandleFunc("GET /apps/new", c.authorized(true, c.externalAppEditor))
	mux.HandleFunc("POST /apps/new", c.managed("external_app.create", c.externalAppEditor))
	mux.HandleFunc("GET /apps/{clientID}", c.authorized(true, c.externalAppEditor))
	mux.HandleFunc("POST /apps/{clientID}", c.managed("external_app.update", c.externalAppEditor))
	mux.HandleFunc("POST /apps/{clientID}/rotate", c.managed("external_app.rotate", c.externalAppRotate))
	mux.HandleFunc("GET /apps/{clientID}/delete", c.authorized(true, c.externalAppDelete))
	mux.HandleFunc("POST /apps/{clientID}/delete", c.managed("external_app.delete", c.externalAppDelete))
}

func (c console) externalApps(w http.ResponseWriter, r *http.Request, u store.User) {
	available, err := c.store.AvailableExternalApps(r.Context(), u.ID)
	if err != nil {
		dbFailure(w, err)
		return
	}
	apps := available
	eligible := map[string]bool{}
	for _, app := range available {
		eligible[app.ClientID] = true
	}
	if u.Role == "admin" {
		apps, err = c.store.ExternalApps(r.Context())
		if err != nil {
			dbFailure(w, err)
			return
		}
	}
	c.render(w, r, 200, "external-apps.html", map[string]any{"title": "外部应用", "section": "apps", "user": u, "apps": apps, "eligible": eligible, "discovery": c.origin + "/.well-known/openid-configuration"})
}

func (c console) launchExternalApp(w http.ResponseWriter, r *http.Request, u store.User) {
	raw, err := c.store.ExternalAppLoginURI(r.Context(), r.PathValue("clientID"), u.ID)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	target, err := url.Parse(raw)
	if err != nil {
		dbFailure(w, err)
		return
	}
	query := target.Query()
	query.Set("iss", c.origin)
	target.RawQuery = query.Encode()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

func (c console) loadExternalApp(w http.ResponseWriter, r *http.Request) (store.ExternalApp, bool) {
	id := r.PathValue("clientID")
	app, err := c.store.ExternalApp(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return app, false
	}
	if err != nil {
		dbFailure(w, err)
		return app, false
	}
	audit.ManagementTarget(r, app.ID, 0, app.Name)
	return app, true
}

func externalURILines(raw string) []string {
	var out []string
	for line := range strings.SplitSeq(raw, "\n") {
		if value := strings.TrimSpace(line); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func (c console) externalAppEditor(w http.ResponseWriter, r *http.Request, u store.User) {
	app := store.ExternalApp{ClientType: "confidential", SubjectSource: "app", ConsentPolicy: "first", Enabled: true}
	if r.PathValue("clientID") != "" {
		var ok bool
		app, ok = c.loadExternalApp(w, r)
		if !ok {
			return
		}
	}
	if r.Method == http.MethodGet {
		c.renderExternalApp(w, r, u, app, 200, "", "")
		return
	}
	app.Name = r.PostForm.Get("name")
	if app.ClientID == "" {
		app.ClientType = r.PostForm.Get("client_type")
		app.SubjectSource = r.PostForm.Get("subject_source")
	}
	app.ConsentPolicy = r.PostForm.Get("consent_policy")
	app.RedirectURIs = externalURILines(r.PostForm.Get("redirect_uris"))
	app.PostLogoutRedirectURIs = externalURILines(r.PostForm.Get("post_logout_redirect_uris"))
	app.InitiateLoginURI = strings.TrimSpace(r.PostForm.Get("initiate_login_uri"))
	app.AllUsers = r.PostForm.Get("access") == "all"
	app.Enabled = r.PostForm.Has("enabled")
	if !app.AllUsers {
		app.AllowedUserIDs = nil
		for _, raw := range r.PostForm["allowed_user"] {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				c.renderExternalApp(w, r, u, app, 400, "用户选择无效", "")
				return
			}
			app.AllowedUserIDs = append(app.AllowedUserIDs, id)
		}
	}
	var err error
	if app.ClientID == "" {
		var created store.ExternalApp
		var secret string
		created, secret, err = c.store.CreateExternalApp(r.Context(), app)
		if err == nil {
			if secret != "" {
				c.renderExternalApp(w, r, u, created, 201, "", secret)
				return
			}
			http.Redirect(w, r, "/apps/"+created.ClientID+"?saved=1", http.StatusSeeOther)
			return
		}
	} else {
		err = c.store.UpdateExternalApp(r.Context(), app)
		if err == nil {
			http.Redirect(w, r, "/apps/"+app.ClientID+"?saved=1", http.StatusSeeOther)
			return
		}
	}
	if errors.Is(err, store.ErrBadInput) {
		c.renderExternalApp(w, r, u, app, 400, strings.TrimPrefix(err.Error(), store.ErrBadInput.Error()+"："), "")
		return
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	dbFailure(w, err)
}

func (c console) renderExternalApp(w http.ResponseWriter, r *http.Request, u store.User, app store.ExternalApp, status int, message, secret string) {
	users, err := c.store.Users(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	action := "/apps/new"
	title := "新建外部应用"
	if app.ClientID != "" {
		action = "/apps/" + app.ClientID
		title = "编辑外部应用"
	}
	c.render(w, r, status, "external-app.html", map[string]any{"title": title, "section": "apps", "user": u, "users": users, "app": app, "action": action, "error": message, "secret": secret,
		"redirects": strings.Join(app.RedirectURIs, "\n"), "logout_redirects": strings.Join(app.PostLogoutRedirectURIs, "\n"), "discovery": c.origin + "/.well-known/openid-configuration"})
}

func (c console) externalAppRotate(w http.ResponseWriter, r *http.Request, u store.User) {
	app, ok := c.loadExternalApp(w, r)
	if !ok {
		return
	}
	if app.ClientType != "confidential" {
		http.Error(w, "仅机密客户端支持轮换密钥", 400)
		return
	}
	secret, err := c.store.RotateExternalAppSecret(r.Context(), app.ClientID)
	if err != nil {
		dbFailure(w, err)
		return
	}
	c.renderExternalApp(w, r, u, app, 200, "", secret)
}

func (c console) externalAppDelete(w http.ResponseWriter, r *http.Request, u store.User) {
	app, ok := c.loadExternalApp(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		c.render(w, r, 200, "external-app-delete.html", map[string]any{"title": "删除外部应用", "section": "apps", "app": app, "user": u})
		return
	}
	if err := c.store.DeleteExternalApp(r.Context(), app.ClientID); err != nil {
		dbFailure(w, err)
		return
	}
	http.Redirect(w, r, "/apps", 303)
}
