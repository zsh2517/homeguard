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
	site := store.Site{ID: 7, Name: "<unsafe>", AllowedUserIDs: []int64{4}, UpstreamHostMode: "custom", UpstreamHost: "service:8443", Enabled: true}
	ctx := map[string]any{"user": user, "users": []store.User{user}, "account": user, "sites": []store.Site{site}, "site": site, "action": "/sites/7", "csrf_token": "form-proof", "continue_path": "/oidc/authorize?state=abc&scope=openid"}
	for page, parts := range map[string][]string{
		"login.html":   {`action="/login"`, "state=abc&amp;scope=openid"},
		"site.html":    {`name="allowed_user_ids" value="4" checked`, `value="custom" selected`, `value="service:8443"`, "&lt;unsafe&gt;"},
		"sites.html":   {"/sites/7/edit", "/sites/7/delete", "&lt;unsafe&gt;"},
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
