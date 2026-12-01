package console

import (
	"fmt"
	"net/http"
	"net/url"

	"homelab-gateway/internal/store"
)

type identityField struct {
	Code, Label, Help string
	Header            *store.IdentityHeader
}

func identityHeaderFields(settings *store.IdentityHeaders) []identityField {
	return []identityField{
		{"uid", "UID", "账户登录时传用户 ID，未登录时传 0，使用独立密码时传 -1。", &settings.UID},
		{"username", "用户名", "账户登录时传用户名，其余情况留空。", &settings.Username},
		{"email", "邮箱", "账户登录时传邮箱，其余情况留空。", &settings.Email},
		{"password_id", "独立密码 ID", "使用独立密码时传对应记录的 ID。", &settings.PasswordID},
		{"password_name", "独立密码名称", "使用独立密码时传对应记录的名称。", &settings.PasswordName},
		{"password", "独立密码原文", "勾选后，本站上游可读取本次验证所用的完整独立密码。", &settings.Password},
		{"data", "完整数据（JSON）", "包含身份信息和时间，独立密码原文须单独勾选。", &settings.Data},
	}
}

func readIdentityHeaderForm(form url.Values, site *store.Site) {
	// An editor opened before this feature should preserve the site's settings.
	if !form.Has("identity_headers_present") {
		return
	}
	settings := store.DefaultIdentityHeaders()
	settings.Enabled = form.Has("identity_headers_enabled")
	for _, field := range identityHeaderFields(&settings) {
		field.Header.Enabled = form.Has("identity_" + field.Code + "_enabled")
		if name := form.Get("identity_" + field.Code + "_name"); name != "" {
			field.Header.Name = name
		}
	}
	site.IdentityHeaders = &settings
	site.IdentityHeaderKey = form.Get("identity_header_key")
	site.ClearIdentityHeaderKey = form.Has("clear_identity_header_key")
}

func (c console) revealIdentityKey(w http.ResponseWriter, r *http.Request, user store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	secret, err := c.store.IdentityHeaderKey(r.Context(), id)
	if err != nil {
		status, msg := formResult(err)
		http.Error(w, msg, status)
		return
	}
	if secret == "" {
		http.Error(w, "该站点尚未设置加密密钥。", http.StatusNotFound)
		return
	}
	if r.Header.Get("Accept") == "text/plain" {
		plaintextPassword(w, secret)
		return
	}
	c.render(w, r, 200, "password.html", map[string]any{
		"user": user, "title": "查看上游身份传递密钥", "secret": secret, "credential_label": "密钥",
		"reveal_url": r.URL.Path, "back": fmt.Sprintf("/sites/%d/edit#identity-headers", id), "back_label": "返回上游身份传递",
	})
}
