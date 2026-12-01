package console

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestIdentityHeaderEditor(t *testing.T) {
	form := url.Values{
		"visibility": {"public"}, "identity_headers_present": {"1"}, "identity_headers_enabled": {"on"},
		"identity_uid_enabled": {"on"}, "identity_uid_name": {"X-User-ID"}, "identity_password_name_enabled": {"on"},
		"identity_header_key": {"test-key-must-not-appear-in-page"},
	}
	site, err := submittedSite(form, 13)
	if err != nil {
		t.Fatal(err)
	}
	h := site.IdentityHeaders
	if !h.Enabled || !h.UID.Enabled || h.UID.Name != "X-User-ID" || !h.PasswordName.Enabled || h.PasswordID.Enabled || h.Password.Enabled || h.Email.Name != "X-HOMEGUARD-EMAIL" {
		t.Fatal("incorrect field mappings")
	}
	h.HasKey = true
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	withKey := httptest.NewRecorder()
	if err := renderer.Render(withKey, 200, "site.html", map[string]any{"site": site, "passwords": []passwordRow{{ID: 8}}, "identity_fields": identityHeaderFields(h)}); err != nil {
		t.Fatal(err)
	}
	html := withKey.Body.String()
	for _, part := range []string{`name="identity_headers_enabled" checked`, `value="X-User-ID"`, `name="identity_password_name_enabled" checked`,
		`aria-label="显示密钥"`, `aria-label="复制密钥"`, `aria-label="复制密码"`, `action="/sites/13/identity-key/reveal"`, `href="#identity-headers"`} {
		if !strings.Contains(html, part) {
			t.Errorf("missing %s", part)
		}
	}
	if strings.Contains(html, site.IdentityHeaderKey) || strings.Count(html, `src="/assets/password-actions.js"`) != 1 {
		t.Error("unexpected key disclosure or duplicate click handlers")
	}
	legacy := store.Site{}
	readIdentityHeaderForm(url.Values{}, &legacy)
	if legacy.IdentityHeaders != nil || legacy.IdentityHeaderKey != "" || legacy.ClearIdentityHeaderKey {
		t.Fatal("legacy form overwrites identity forwarding configuration")
	}
}
