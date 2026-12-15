package console

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/turnstile"
)

func registerURL(next string) string {
	if next == "" {
		return "/register"
	}
	return "/register?" + url.Values{"continue": {next}}.Encode()
}

func (c console) registerRegistration(mux *http.ServeMux) {
	mux.HandleFunc("GET /register", c.registerAccount)
	mux.HandleFunc("POST /register", checkedForm(c.registerAccount))
	mux.HandleFunc("GET /system/registration", c.authorized(true, c.registrationSettings))
	mux.HandleFunc("POST /system/registration", c.managed("system.registration", c.registrationSettings))
	mux.HandleFunc("GET /system/invitations", c.authorized(true, c.listInvitations))
	mux.HandleFunc("POST /system/invitations", c.managed("invitation.create", c.createInvitation))
	mux.HandleFunc("POST /system/invitations/{id}/reveal", c.managed("invitation.reveal", c.revealInvitation))
	mux.HandleFunc("POST /system/invitations/{id}/expiry", c.managed("invitation.expiry", c.changeInvitation))
	mux.HandleFunc("POST /system/invitations/{id}/disable", c.managed("invitation.disable", c.changeInvitation))
}

func (c console) registrationSettings(w http.ResponseWriter, r *http.Request, u store.User) {
	data := map[string]any{"user": u, "title": "注册与登录", "system_tab": "registration", "section": "system", "saved": r.Method == http.MethodGet && r.URL.Query().Get("saved") == "1"}
	if r.Method == http.MethodPost {
		mode, lines := r.PostForm.Get("mode"), r.PostForm.Get("domains")
		if mode != "domains" && !r.PostForm.Has("domains") {
			// Hidden controls are disabled. Do not erase the saved list.
			stored, err := c.store.RegistrationPolicy(r.Context())
			if err != nil {
				dbFailure(w, err)
				return
			}
			lines = strings.Join(stored.Domains, "\n")
		}
		p, err := store.ParseRegistrationPolicy(mode, lines)
		if err != nil {
			data["mode"], data["domains"], data["error"] = mode, lines, err.Error()
			c.render(w, r, 400, "system-registration.html", data)
			return
		}
		if err = c.store.SetRegistrationPolicy(r.Context(), p); err != nil {
			dbFailure(w, err)
			return
		}
		http.Redirect(w, r, "/system/registration?saved=1", http.StatusSeeOther)
		return
	}
	p, err := c.store.RegistrationPolicy(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	data["mode"], data["domains"] = p.Mode, strings.Join(p.Domains, "\n")
	c.render(w, r, 200, "system-registration.html", data)
}

func registrationError(err error) (int, string) {
	switch {
	case errors.Is(err, store.ErrRegistrationClosed), errors.Is(err, store.ErrRegistrationDomain), errors.Is(err, store.ErrInvalidInvite):
		return 403, err.Error()
	case errors.Is(err, store.ErrRegistrationInput), errors.Is(err, store.ErrInviteExpiry):
		return 400, err.Error()
	case errors.Is(err, store.ErrInviteUnavailable), errors.Is(err, store.ErrRegistrationName):
		return 409, err.Error()
	default:
		return formResult(err)
	}
}

func registrationField(err error, username string) (string, string) {
	switch {
	case errors.Is(err, store.ErrRegistrationInput):
		if !store.ValidUser(store.User{Username: username, Role: "user"}) {
			return "username", "用户名须以英文字母或数字开头，长度不超过 64 个字符，只能包含英文字母、数字及 . _ @ -。"
		}
		return "password", "密码须为 8 至 72 字节，请重新填写。"
	case errors.Is(err, store.ErrRegistrationName):
		return "username", ""
	case errors.Is(err, store.ErrInvalidInvite), errors.Is(err, store.ErrRegistrationClosed):
		return "invite", ""
	case errors.Is(err, store.ErrRegistrationDomain), errors.Is(err, store.ErrInvalidEmail), errors.Is(err, store.ErrEmailInUse):
		return "email", ""
	default:
		return "", ""
	}
}

func (c console) registerAccount(w http.ResponseWriter, r *http.Request) {
	form := r.URL.Query()
	if r.Method == http.MethodPost {
		form = r.PostForm
	}
	next, ok := continuation(form.Get("continue"))
	if !ok {
		http.Error(w, "无效的注册返回地址", 400)
		return
	}
	p, err := c.store.RegistrationPolicy(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	invite := strings.TrimSpace(form.Get("invite"))
	username := strings.TrimSpace(form.Get("username"))
	email := strings.TrimSpace(form.Get("email"))
	params := url.Values{}
	if next != "" {
		params.Set("continue", next)
	}
	login := "/login"
	if len(params) > 0 {
		login += "?" + params.Encode()
	}
	data := map[string]any{"title": "注册账户", "mode": p.Mode, "domains": strings.Join(p.Domains, "、"), "login_url": login,
		"continue_path": next, "invite": invite, "username": username, "nickname": form.Get("nickname"), "email": email}
	status := 200
	if r.Method == http.MethodPost {
		event := audit.Event{Kind: "registration", Result: "success", Method: "public", Username: username}
		if invite != "" {
			event.Method = "invitation"
		}
		if err := turnstile.Check(r, c.store.DB, turnstile.Registration, r.PostForm.Get(turnstile.Field)); err != nil {
			status, reason, message := turnstile.Failure(err)
			event.Result, event.Reason = "failure", reason
			audit.Write(c.store.DB, r, event)
			data["error"] = message
			c.render(w, r, status, "register.html", data)
			return
		}
		_, err = c.store.Register(r.Context(), username, form.Get("nickname"), form.Get("password"), email, invite)
		if err == nil {
			audit.Write(c.store.DB, r, event)
			params.Set("registered", "1")
			http.Redirect(w, r, "/login?"+params.Encode(), http.StatusSeeOther)
			return
		}
		status, data["error"] = registrationError(err)
		field, message := registrationField(err, username)
		data["error_field"] = field
		if message != "" {
			data["error"] = message
		}
		event.Result = "failure"
		event.Reason = http.StatusText(status)
		audit.Write(c.store.DB, r, event)
	}
	c.render(w, r, status, "register.html", data)
}

type inviteRow struct {
	ID                                int64
	Status, Created, Expiry, Username string
	Editable, CanReveal               bool
}

func (c console) renderInvitations(w http.ResponseWriter, r *http.Request, u store.User, status int, extra map[string]any) {
	items, err := c.store.Invitations(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	rows := make([]inviteRow, 0, len(items))
	for _, item := range items {
		row := inviteRow{ID: item.ID, Created: item.CreatedAt.In(editorZone).Format("2006-01-02 15:04"), Expiry: item.ExpiresAt.In(editorZone).Format(editorTime + ":05"), Username: item.Username, Editable: !item.Disabled && !item.Used}
		row.CanReveal = item.CanReveal
		switch {
		case item.Used:
			row.Status = "已使用"
		case item.Disabled:
			row.Status = "已停用"
		case item.Expired:
			row.Status = "已过期"
		default:
			row.Status = "可使用"
		}
		rows = append(rows, row)
	}
	data := map[string]any{"user": u, "title": "邀请码", "section": "system", "system_tab": "invitations", "invites": rows, "saved": r.Method == http.MethodGet && r.URL.Query().Get("saved") == "1"}
	for k, v := range extra {
		data[k] = v
	}
	c.render(w, r, status, "system-invitations.html", data)
}

func (c console) listInvitations(w http.ResponseWriter, r *http.Request, u store.User) {
	c.renderInvitations(w, r, u, 200, nil)
}

func (c console) createInvitation(w http.ResponseWriter, r *http.Request, u store.User) {
	exp, err := passwordExpiry(r.PostForm.Get("expires_at"))
	if err != nil {
		c.renderInvitations(w, r, u, 400, map[string]any{"error": err.Error()})
		return
	}
	code, err := c.store.CreateInvitation(r.Context(), exp)
	if err != nil {
		status, msg := registrationError(err)
		c.renderInvitations(w, r, u, status, map[string]any{"error": msg})
		return
	}
	c.renderInvitations(w, r, u, 201, map[string]any{"issued_code": code, "issued_link": c.inviteURL(code)})
}

func (c console) inviteURL(code string) string {
	return c.origin + "/register?" + url.Values{"invite": {code}}.Encode()
}

func (c console) revealInvitation(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	audit.ManagementTarget(r, id, 0, "邀请码")
	code, err := c.store.RevealInvitation(r.Context(), id)
	if errors.Is(err, store.ErrInviteNotRecoverable) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		status, msg := formResult(err)
		http.Error(w, msg, status)
		return
	}
	if r.Header.Get("Accept") == "text/plain" {
		if r.PostForm.Get("credential_action") == "copy_link" {
			plaintextPassword(w, c.inviteURL(code))
		} else {
			plaintextPassword(w, code)
		}
		return
	}
	// Non-scripted browsers can still reveal and select either field.
	c.renderInvitations(w, r, u, http.StatusOK, map[string]any{"issued_code": code, "issued_link": c.inviteURL(code), "revealed_id": id})
}

func (c console) changeInvitation(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	audit.ManagementTarget(r, id, 0, "邀请码")
	var expiry *time.Time
	if strings.HasSuffix(r.URL.Path, "/expiry") {
		var err error
		expiry, err = passwordExpiry(r.PostForm.Get("expires_at"))
		if err != nil || expiry == nil {
			c.renderInvitations(w, r, u, 400, map[string]any{"error": "请输入有效的到期时间。"})
			return
		}
	}
	if err := c.store.UpdateInvitation(r.Context(), id, expiry); err != nil {
		status, msg := registrationError(err)
		c.renderInvitations(w, r, u, status, map[string]any{"error": msg})
		return
	}
	http.Redirect(w, r, "/system/invitations?saved=1", http.StatusSeeOther)
}
