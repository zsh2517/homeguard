package console

import (
	"net/http/httptest"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestEmbeddedTemplates(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	user := store.User{ID: 4, Username: "owner", Role: "admin", Enabled: true}
	site := store.Site{ID: 7, Name: "<unsafe>", AllowedUserIDs: []int64{4}, AllowedUsernames: []string{"reader"}, Aliases: []string{"http://alias.home:8080"}, UserAuth: true, PasswordAuth: true, Policy: "allowlist", ActivePasswordCount: 2, UpstreamHostMode: "custom", UpstreamHost: "service:8443", Enabled: true}
	ctx := map[string]any{"user": user, "users": []store.User{user}, "account": user, "sites": siteRows([]store.Site{site}), "site": site, "passwords": []passwordRow{{ID: 19, Name: "family"}}, "secret": "not-sent-on-edit", "action": "/sites/7", "csrf_token": "form-proof", "continue_path": "/oidc/authorize?state=abc&scope=openid"}
	for page, parts := range map[string][]string{
		"login.html":   {`action="/login"`, "state=abc&amp;scope=openid"},
		"site.html":    {`name="allowed_user_ids" value="4" checked`, `value="custom" selected`, `value="service:8443"`, "/sites/7/passwords/19/reveal", "href=\"#upstream\"", "&lt;unsafe&gt;"},
		"sites.html":   {"/sites/7/edit", "/sites/7/delete", "&lt;unsafe&gt;", "<li>http://alias.home:8080</li>", "Host: service:8443", "指定用户（1）", "reader", "有效独立密码（2）"},
		"profile.html": {"我的账户", "owner"},
		"users.html":   {"/users/4/edit", "管理员"},
		"user.html":    {`value="owner"`, "新密码"},
	} {
		t.Run(page, func(t *testing.T) {
			w := httptest.NewRecorder()
			if err := renderer.Render(w, 200, page, ctx); err != nil {
				t.Fatal(err)
			}
			html := w.Body.String()
			if page == "site.html" && strings.Contains(html, "not-sent-on-edit") {
				t.Error("initial HTML contains a secret")
			}
			if strings.Contains(html, "<unsafe>") {
				t.Fatal("unescaped text")
			}
			for _, want := range append(parts, `name="csrf_token" value="form-proof"`, `href="/assets/console.css"`) {
				if !strings.Contains(html, want) {
					t.Errorf("missing %q in %s", want, html)
				}
			}
		})
	}
}

func TestSiteListSummaries(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	admin := store.User{ID: 1, Username: "admin", Role: "admin"}
	for _, tc := range []struct {
		label        string
		site         store.Site
		want, absent []string
	}{
		{"public", store.Site{Policy: "public", UserAuth: true, PasswordAuth: true, UpstreamURL: "https://backend.home:4443/private"},
			[]string{"公开", "Host: backend.home:4443"}, []string{"指定用户（", "独立密码（", "所有已登录用户"}},
		{"password only", store.Site{Policy: "allowlist", UserAuth: false, PasswordAuth: true, UpstreamHostMode: "request", ActivePasswordCount: 0},
			[]string{"有效独立密码（0）", "Host: 跟随请求域名"}, []string{"指定用户（", "所有已登录用户"}},
		{"any user", store.Site{Policy: "authenticated", UserAuth: true, PasswordAuth: false, UpstreamURL: "http://192.168.1.1"},
			[]string{"所有已登录用户", "Host: 192.168.1.1"}, []string{"指定用户（", "独立密码（"}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			w := httptest.NewRecorder()
			err := renderer.Render(w, 200, "sites.html", map[string]any{"title": "站点管理", "user": admin, "sites": siteRows([]store.Site{tc.site})})
			if err != nil {
				t.Fatal(err)
			}
			html := w.Body.String()
			for _, text := range tc.want {
				if !strings.Contains(html, text) {
					t.Errorf("missing %q", text)
				}
			}
			for _, text := range tc.absent {
				if strings.Contains(html, text) {
					t.Errorf("unexpected %q", text)
				}
			}
		})
	}
}
