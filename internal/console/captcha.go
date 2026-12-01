package console

import (
	_ "embed"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/turnstile"
)

//go:embed static/login-captcha.js
var loginCaptchaScript []byte

func (c console) registerCaptcha(mux *http.ServeMux) {
	mux.HandleFunc("GET /assets/login-captcha.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, loginCaptchaScript) })
	mux.HandleFunc("GET /system/captcha", c.authorized(true, c.captchaSettings))
	mux.HandleFunc("POST /system/captcha", c.managed("system.captcha", c.captchaSettings))
}

func (c console) captchaSettings(w http.ResponseWriter, r *http.Request, u store.User) {
	settings, err := turnstile.Load(r.Context(), c.store.DB)
	if err != nil {
		dbFailure(w, err)
		return
	}
	status := http.StatusOK
	message := ""
	if r.Method == http.MethodPost {
		settings.SiteKey = r.PostForm.Get("site_key")
		settings.Login, settings.Registration, settings.SitePassword = r.PostForm.Has("login"), r.PostForm.Has("registration"), r.PostForm.Has("site_password")
		err = turnstile.Save(r.Context(), c.store.DB, settings, r.PostForm.Get("secret_key"))
		switch {
		case err == nil:
			http.Redirect(w, r, "/system/captcha?saved=1", http.StatusSeeOther)
			return
		case errors.Is(err, turnstile.ErrSettings):
			status, message = http.StatusBadRequest, turnstile.ErrSettings.Error()
		default:
			dbFailure(w, err)
			return
		}
	}
	c.render(w, r, status, "system-captcha.html", map[string]any{"user": u, "title": "验证码", "section": "system", "system_tab": "captcha", "captcha": settings, "error": message, "saved": r.Method == http.MethodGet && r.URL.Query().Get("saved") == "1"})
}

func (c console) checkCaptcha(w http.ResponseWriter, r *http.Request, action turnstile.Action, method, username string) bool {
	err := turnstile.Check(r, c.store.DB, action, r.PostForm.Get(turnstile.Field))
	if err == nil {
		return true
	}
	status, reason, message := turnstile.Failure(err)
	kind := "account_login"
	retry := "/login"
	retryLabel := "返回登录"
	q := url.Values{}
	if action == turnstile.Registration {
		kind = "registration"
		method = "public"
		retry = "/register"
		retryLabel = "返回注册"
		if invite := strings.TrimSpace(r.PostForm.Get("invite")); invite != "" {
			q.Set("invite", invite)
			method = "invitation"
		}
	}
	if next, ok := continuation(r.PostForm.Get("continue")); ok && next != "" {
		q.Set("continue", next)
	}
	if len(q) > 0 {
		retry += "?" + q.Encode()
	}
	audit.Write(c.store.DB, r, audit.Event{Kind: kind, Method: method, Result: "failure", Reason: reason, Username: username})
	if method == "passkey" {
		http.Error(w, message, status)
	} else {
		c.render(w, r, status, "external-error.html", map[string]any{"title": "人机验证", "error": message, "retry": retry, "retry_label": retryLabel})
	}
	return false
}
