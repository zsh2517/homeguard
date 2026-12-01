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
	for _, ok := range []string{"", "/oidc/authorize?client_id=2&state=abc"} {
		if path, valid := continuation(ok); !valid || path != ok {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"//elsewhere.test/oidc/authorize", "http://elsewhere.test/oidc/authorize", "/sites", "/oidc/%61uthorize", "/oidc/authorize/../sites"} {
		if _, valid := continuation(bad); valid {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestConsoleLoginForm(t *testing.T) {
	handler, err := New(&store.Store{}, "home.test")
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
	if anon.Code != 303 || anon.Header().Get("Location") != "/login" {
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
