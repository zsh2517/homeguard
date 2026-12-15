package console

import (
	_ "embed"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/mailer"
	"homelab-gateway/internal/store"
)

//go:embed static/police-filing.png
var policeIcon []byte

//go:embed static/account-system.js
var accountSystemScript []byte

func (c console) registerSystem(mux *http.ServeMux) {
	mux.HandleFunc("GET /assets/account-system.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, accountSystemScript) })
	mux.HandleFunc("GET /system", c.authorized(true, func(w http.ResponseWriter, r *http.Request, _ store.User) {
		http.Redirect(w, r, "/system/registration", http.StatusSeeOther)
	}))
	c.registerRegistration(mux)
	mux.HandleFunc("GET /system/sessions", c.authorized(true, c.sessionLifetimes))
	mux.HandleFunc("POST /system/sessions", c.managed("system.sessions", c.sessionLifetimes))
	c.registerCaptcha(mux)
	c.registerProxy(mux)
	mux.HandleFunc("GET /system/filing", c.authorized(true, c.filingPage))
	mux.HandleFunc("POST /system/filing", c.managed("system.filing", c.filingPage))
	mux.HandleFunc("GET /system/mail", c.authorized(true, c.mailPage))
	mux.HandleFunc("POST /system/mail", c.managed("system.mail", c.mailPage))
	mux.HandleFunc("POST /system/mail/test", c.managed("system.mail_test", c.testMail))
	mux.HandleFunc("GET /system/misc", c.authorized(true, c.miscPage))
	mux.HandleFunc("POST /system/misc", c.managed("system.misc", c.miscPage))
	mux.HandleFunc("GET /assets/police-filing.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		if r.Method != http.MethodHead {
			_, _ = w.Write(policeIcon)
		}
	})
}

func (c console) miscPage(w http.ResponseWriter, r *http.Request, u store.User) {
	if r.Method == http.MethodPost {
		settings := store.MiscSettings{ShowSiteNameOnError: r.PostForm.Has("show_site_name_on_error")}
		if err := c.store.SaveMiscSettings(r.Context(), settings); err != nil {
			dbFailure(w, err)
			return
		}
		http.Redirect(w, r, "/system/misc?saved=1", http.StatusSeeOther)
		return
	}
	settings, err := c.store.MiscSettings(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	c.render(w, r, http.StatusOK, "system-misc.html", map[string]any{
		"user": u, "title": "杂项设置", "section": "system", "system_tab": "misc",
		"misc": settings, "saved": r.URL.Query().Get("saved") == "1",
	})
}

func (c console) filingPage(w http.ResponseWriter, r *http.Request, u store.User) {
	f, err := c.store.Filing(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	status, message := 200, ""
	if r.Method == http.MethodPost {
		f = store.Filing{ICP: strings.TrimSpace(r.PostForm.Get("icp")), Police: strings.TrimSpace(r.PostForm.Get("police")), Other: []store.FilingLink{}}
		names, links := r.PostForm["other_name"], r.PostForm["other_url"]
		if len(names) != len(links) {
			http.Error(w, "备案名称和链接须成对填写。", 400)
			return
		}
		for i := range names {
			name, link := strings.TrimSpace(names[i]), strings.TrimSpace(links[i])
			if name != "" || link != "" {
				f.Other = append(f.Other, store.FilingLink{Label: name, URL: link})
			}
		}
		if err = f.Validate(); err != nil {
			status, message = 400, err.Error()
		} else if err = c.store.SaveFiling(r.Context(), f); err != nil {
			dbFailure(w, err)
			return
		} else {
			http.Redirect(w, r, "/system/filing?saved=1", http.StatusSeeOther)
			return
		}
	}
	c.render(w, r, status, "system-filing.html", map[string]any{"user": u, "title": "备案号", "section": "system", "system_tab": "filing", "filing": f, "error": message, "saved": r.URL.Query().Get("saved") == "1" && status == 200})
}

func (c console) mailPage(w http.ResponseWriter, r *http.Request, u store.User) {
	cfg, err := c.store.MailConfig(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	saved := cfg
	message, status := "", 200
	if r.Method == http.MethodPost {
		cfg.Mode = r.PostForm.Get("mode")
		if cfg.Mode == "smtp" {
			cfg.Host = strings.TrimSpace(r.PostForm.Get("host"))
			cfg.Port, _ = strconv.Atoi(r.PostForm.Get("port"))
			cfg.From = strings.TrimSpace(r.PostForm.Get("from"))
			cfg.Transport = r.PostForm.Get("transport")
			cfg.Username = strings.TrimSpace(r.PostForm.Get("username"))
		}
		if err = cfg.Validate(); err != nil {
			status, message = 400, err.Error()
		} else if err = c.store.SaveMail(r.Context(), cfg, r.PostForm.Get("password"), r.PostForm.Has("clear_password")); errors.Is(err, store.ErrMailPassword) {
			status, message = 400, err.Error()
		} else if err != nil {
			dbFailure(w, err)
			return
		} else {
			http.Redirect(w, r, "/system/mail?saved=1", http.StatusSeeOther)
			return
		}
	}
	c.render(w, r, status, "system-mail.html", map[string]any{
		"user": u, "title": "邮件服务", "section": "system", "system_tab": "mail",
		"mail": cfg, "stored_mail": saved, "error": message,
		"saved": r.URL.Query().Get("saved") == "1" && status == 200,
		"sent":  r.URL.Query().Get("sent") == "1" && status == 200,
	})
}

func (c console) testMail(w http.ResponseWriter, r *http.Request, u store.User) {
	to := strings.TrimSpace(r.PostForm.Get("recipient"))
	cfg, err := c.store.MailConfig(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	status, message := 400, "请先启用 SMTP 并填写有效的收件邮箱。"
	if cfg.Mode == "smtp" && mailer.Mailbox(to) {
		audit.ManagementTarget(r, 0, 0, to)
		if err = c.store.SendMail(r.Context(), to, "HomeGuard 测试邮件", "网关已通过当前 SMTP 配置发送这封测试邮件。"); err == nil {
			http.Redirect(w, r, "/system/mail?sent=1", http.StatusSeeOther)
			return
		}
		status, message = 502, "发送失败，请检查 SMTP 地址、端口、加密方式和登录凭据。"
	}
	c.render(w, r, status, "system-mail.html", map[string]any{"user": u, "title": "邮件服务", "section": "system", "system_tab": "mail", "mail": cfg, "stored_mail": cfg, "recipient": to, "error": message})
}
