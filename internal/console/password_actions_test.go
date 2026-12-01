package console

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/audit"
)

func TestAuditWindowBound(t *testing.T) {
	for _, bad := range []string{"-1", "", "1.5", "9223372036854775808"} {
		if _, err := auditFilters(url.Values{"through": {bad}}); err == nil {
			t.Errorf("accepted cursor %q", bad)
		}
	}
	f, err := auditFilters(url.Values{"through": {"113"}, "page": {"2"}})
	if err != nil || f.ThroughID != 113 || f.Page != 2 {
		t.Fatalf("unexpected audit window %+v, %v", f, err)
	}
}

func TestPasswordActionTemplates(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	const secret = "only<this>&password"
	const escaped = "only&lt;this&gt;&amp;password"
	entry := auditEntry{Row: audit.Row{ID: 9, CanReveal: true}}
	for _, tc := range []struct {
		name, page       string
		data             map[string]any
		actions, visible bool
	}{
		{"success audit before reveal", "audit.html", map[string]any{"entries": []auditEntry{entry}}, true, false},
		{"failure audit", "audit.html", map[string]any{"entries": []auditEntry{{Row: audit.Row{ID: 8}, Masked: true}}}, false, false},
		{"audit fallback", "audit.html", map[string]any{"entries": []auditEntry{{Row: entry.Row, Secret: secret}}}, true, true},
		{"site fallback", "password.html", map[string]any{"secret": secret, "reveal_url": "/sites/1/passwords/1/reveal", "back": "/sites/1/edit#passwords"}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.data["csrf_token"] = "test-token"
			tc.data["filter"] = audit.Filter{}
			w := httptest.NewRecorder()
			if err := renderer.Render(w, 200, tc.page, tc.data); err != nil {
				t.Fatal(err)
			}
			body := w.Body.String()
			for _, needle := range []string{"data-password-actions", `title="显示密码"`, `aria-label="复制密码"`, `name="csrf_token" value="test-token"`} {
				if strings.Contains(body, needle) != tc.actions {
					t.Errorf("presence of %q did not match reveal permission", needle)
				}
			}
			if strings.Contains(body, secret) || strings.Contains(body, escaped) != tc.visible {
				t.Error("unexpected credential escaping or disclosure")
			}
			if !strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("incorrect credential page headers")
			}
		})
	}
}
