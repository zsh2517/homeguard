package console

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestContinuation(t *testing.T) {
	for _, ok := range []string{"", "/oidc/authorize?client_id=2&state=abc", "/sites/42/edit", "/audit?site=gallery.test&result=failure", "/system/mail", "/users"} {
		if path, valid := continuation(ok); !valid || path != ok {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"//elsewhere.test/oidc/authorize", "http://elsewhere.test/oidc/authorize", "/sites/2/delete", "/oidc/%61uthorize", "/oidc/authorize/../sites", "/apps/sample/launch", "/login", "/sites%2fnew", "/sites#evil", "/sites/../audit", "/logout"} {
		if _, valid := continuation(bad); valid {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestConsoleLoginForm(t *testing.T) {
	handler, err := New(&store.Store{}, "http://home.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest("GET", "http://home.test/login", nil))
	if get.Code != 200 || !strings.Contains(get.Body.String(), `name="csrf_token"`) {
		t.Fatal("login form missing CSRF field")
	}
	var token *http.Cookie
	for _, c := range get.Result().Cookies() {
		if c.Name == csrfCookie {
			token = c
			break
		}
	}
	if token == nil || !token.HttpOnly {
		t.Fatal("missing host-only CSRF cookie")
	}
	invalidPassword := "abc123"
	data := url.Values{"username": {"echo-user"}, "password": {invalidPassword}, "csrf_token": {token.Value}}
	post := func(form url.Values, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "http://home.test/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(token)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if w := post(data, "http://other.test"); w.Code != 403 {
		t.Errorf("cross-origin login returned %d", w.Code)
	}
	if w := post(data, ""); w.Code != 401 || !strings.Contains(w.Body.String(), "echo-user") || strings.Contains(w.Body.String(), invalidPassword) {
		t.Error("invalid login did not preserve username only")
	}
	data.Set("csrf_token", base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	if w := post(data, ""); w.Code != 403 {
		t.Errorf("incorrect CSRF token returned %d", w.Code)
	}
	anon := httptest.NewRecorder()
	handler.ServeHTTP(anon, httptest.NewRequest("GET", "/users", nil))
	if anon.Code != 303 || anon.Header().Get("Location") != "/login?continue=%2Fusers" {
		t.Errorf("anonymous visitor reached management page: %d", anon.Code)
	}
}

func TestSiteFormValues(t *testing.T) {
	form := url.Values{"upstream_host_mode": {"custom"}, "upstream_host": {"origin.home:8080"}, "allowed_user_ids": {"7", "9"}, "enabled": {"on"}}
	v, err := submittedSite(form, 12)
	if err != nil || v.ID != 12 || !v.Enabled || v.InsecureSkipVerify || v.UpstreamHostMode != "custom" || v.UpstreamHost != "origin.home:8080" || len(v.AllowedUserIDs) != 2 || v.AllowedUserIDs[1] != 9 {
		t.Fatalf("form values: %+v, %v", v, err)
	}
	form.Set("allowed_user_ids", "-4")
	if _, err = submittedSite(form, 12); err == nil {
		t.Error("accepted invalid user ID")
	}
}

func TestPrivateSiteAccessMethods(t *testing.T) {
	for _, tc := range []struct {
		mode       string
		user, pass bool
		wantErr    bool
	}{
		{"private", false, false, true},
		{"private", true, false, false},
		{"private", false, true, false},
		{"private", true, true, false},
		{"public", true, true, false},
	} {
		form := url.Values{"visibility": {tc.mode}, "policy": {"allowlist"}, "allowed_user_ids": {"9"}}
		if tc.user {
			form.Set("user_auth", "on")
		}
		if tc.pass {
			form.Set("password_auth", "on")
		}
		got, err := submittedSite(form, 5)
		if (err != nil) != tc.wantErr {
			t.Errorf("methods %+v: %v", tc, err)
			continue
		}
		if tc.mode == "public" {
			if got.Policy != "public" || got.UserAuth || got.PasswordAuth || len(got.AllowedUserIDs) > 0 {
				t.Errorf("public site kept inactive access methods: %+v", got)
			}
		} else if !tc.wantErr && (got.UserAuth != tc.user || got.PasswordAuth != tc.pass || (len(got.AllowedUserIDs) > 0) != tc.user) {
			t.Errorf("incorrect access methods: %+v", got)
		}
	}
}

func TestPasswordExpiry(t *testing.T) {
	expiry, err := passwordExpiry("2026-12-01T15:32:03.125")
	if err != nil || expiry.UTC().Hour() != 7 || expiry.Nanosecond() != 125000000 {
		t.Fatalf("expiry roundtrip: %v, %v", expiry, err)
	}
	if _, err := passwordExpiry("invalid"); err == nil {
		t.Error("accepted invalid expiry")
	}
	if value, err := passwordExpiry(""); err != nil || value != nil {
		t.Error("empty expiry must be unlimited")
	}
}

func TestSiteFormAliases(t *testing.T) {
	form := url.Values{"visibility": {"public"}, "aliases": {" http://nas.home:8081\r\n\nhttp://backup.home \n"}}
	site, err := submittedSite(form, 1)
	if err != nil || strings.Join(site.Aliases, ",") != "http://nas.home:8081,http://backup.home" {
		t.Fatalf("parsing alternate origins: %+v, %v", site.Aliases, err)
	}
}

func TestSiteAccessLogMode(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	for _, visibility := range []string{"public", "private"} {
		for _, mode := range []struct{ audit, request, label string }{
			{"off", "basic", "基础"}, {"brief", "detailed", "详细"}, {"detailed", "off", "关闭"},
		} {
			t.Run(visibility+"_"+mode.audit, func(t *testing.T) {
				site, err := submittedSite(url.Values{"visibility": {visibility}, "policy": {"authenticated"}, "user_auth": {"on"},
					"access_log_mode": {mode.audit}, "request_log_mode": {mode.request}}, 10)
				if err != nil || site.AccessLogMode != mode.audit || site.RequestLogMode != mode.request {
					t.Fatalf("wrong form audit %q request %q: %v", site.AccessLogMode, site.RequestLogMode, err)
				}
				data := map[string]any{"site": site, "sites": siteRows([]store.Site{site})}
				for page, wants := range map[string][]string{
					"sites.html": {`data-logging="` + mode.audit + `"`, `data-logs="` + mode.request + `"`, `href="/access-logs?site_id=10">` + mode.label + "</a>"},
					"site.html":  {`value="` + mode.audit + `" selected`, `value="` + mode.request + `" selected`},
				} {
					w := httptest.NewRecorder()
					if err := renderer.Render(w, 200, page, data); err != nil {
						t.Fatal(err)
					}
					for _, want := range wants {
						if !strings.Contains(w.Body.String(), want) {
							t.Errorf("%s: missing %s", page, want)
						}
					}
				}
			})
		}
	}
	// Older forms omit mode entirely. The store preserves the current mode on update.
	old, err := submittedSite(url.Values{"visibility": {"public"}}, 10)
	if err != nil || old.AccessLogMode != "" || old.RequestLogMode != "" {
		t.Fatalf("omitted fields overwritten: %q, %q, %v", old.AccessLogMode, old.RequestLogMode, err)
	}
}
