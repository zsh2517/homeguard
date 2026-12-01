package visitor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestSiteLoginPage(t *testing.T) {
	const probe = "http://control.home:18447/oidc/account-status?site_id=7"
	const silent = "/_gateway/login/account?prompt=none&return=%2Fphotos"
	const account = "/_gateway/login/account?return=%2Fphotos"
	for _, tc := range []struct {
		name                     string
		values                   map[string]any
		status                   int
		probe, account, password bool
	}{
		{"mixed initial", map[string]any{"account_url": account, "silent_url": silent, "probe_url": probe, "password_form": true}, 200, true, true, true},
		{"mixed after silent attempt", map[string]any{"account_url": account, "silent_url": silent, "probe_url": probe, "password_form": true, "checked": true}, 200, false, true, true},
		{"password expired", map[string]any{"account_url": account, "silent_url": silent, "probe_url": probe, "password_form": true, "message": "独立密码已过期"}, 403, true, true, true},
		{"password only", map[string]any{"password_form": true}, 200, false, false, true},
		{"account only initial", map[string]any{"account_url": account, "silent_url": silent, "probe_url": probe}, 200, true, true, false},
		{"account only fallback", map[string]any{"account_url": account}, 200, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			Page(w, store.Site{}, tc.status, "欢迎进入", tc.values)
			html, csp := w.Body.String(), w.Header().Get("Content-Security-Policy")
			if w.Code != tc.status {
				t.Fatalf("wrong status %d", w.Code)
			}
			for text, want := range map[string]bool{
				`id="account-check"`: tc.probe, `src="` + ScriptPath + `"`: tc.probe, "使用账户登录": tc.account,
				`<form method="post" action="/_gateway/login">`: tc.password,
				`name="password" type="password"`:               tc.password,
				`name="checked" value="1"`:                      tc.name == "mixed after silent attempt",
			} {
				if strings.Contains(html, text) != want {
					t.Errorf("%q appears=%v wanted=%v", text, !want, want)
				}
			}
			if !strings.Contains(csp, "form-action 'self'") || strings.Contains(csp, "connect-src http://control.home:18447") != tc.probe {
				t.Errorf("unexpected CSP: %q", csp)
			}
			if tc.status >= 400 && !strings.Contains(html, `role="alert"`) {
				t.Error("expected visible error")
			}
		})
	}
}

func TestProbeRemainsScopedToConfiguredEndpoints(t *testing.T) {
	options := map[string]any{"account_url": "/_gateway/login/account", "silent_url": "/_gateway/login/account?prompt=none"}
	for _, bad := range []string{"javascript:alert(1)", "http://op.test;bad/oidc/account-status", "http://*.example/oidc/account-status", "http://x/other", "http://user:pass@op.test/oidc/account-status"} {
		options["probe_url"] = bad
		if got := probeOrigin(options); got != "" {
			t.Errorf("unexpected CSP origin %q for %q", got, bad)
		}
	}
	options["probe_url"] = "http://op.test/oidc/account-status?site_id=3"
	for _, bad := range []string{"https://op.test/_gateway/login/account?prompt=none", "//op.test/_gateway/login/account?prompt=none", "/_gateway/login/account?prompt=login"} {
		options["silent_url"] = bad
		if got := probeOrigin(options); got != "" {
			t.Errorf("unexpected silent URL %q", bad)
		}
	}
}

func TestEmbeddedLoginScript(t *testing.T) {
	for method, code := range map[string]int{"GET": 200, "HEAD": 200, "POST": 405} {
		w := httptest.NewRecorder()
		Script(w, httptest.NewRequest(method, ScriptPath, nil))
		if w.Code != code || (w.Body.Len() != 0) != (method == http.MethodGet) {
			t.Errorf("unexpected %s response", method)
		}
		if method == http.MethodGet && !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
			t.Error("incorrect script MIME type")
		}
	}
}
