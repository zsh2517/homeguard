package identity

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestLoginChoicesAndReturnTarget(t *testing.T) {
	svc := &Service{formKey: []byte(randomValue())}
	for _, account := range []bool{true, false} {
		site := store.Site{ID: 3, Name: "<b>Photos</b>", Enabled: true, PublicURL: "http://photos.home:8000", Policy: "allowlist", UserAuth: account, PasswordAuth: true}
		path := "/album/deep?search=x%2Fy&page=2"
		w := httptest.NewRecorder()
		if svc.Allow(w, httptest.NewRequest("GET", site.PublicURL+path, nil), site) || w.Code != 303 {
			t.Fatalf("initial decision: %d", w.Code)
		}
		login, err := url.Parse(w.Header().Get("Location"))
		if err != nil || login.Path != loginPath || login.Query().Get("return") != path || login.Host != "photos.home:8000" {
			t.Fatalf("unexpected redirect: %v", login)
		}
		w = httptest.NewRecorder()
		if svc.Allow(w, httptest.NewRequest("GET", login.String(), nil), site) || w.Code != 200 {
			t.Fatalf("login decision: %d", w.Code)
		}
		body := w.Body.String()
		if !strings.Contains(body, "使用独立密码登录") || strings.Contains(body, "使用账户登录") != account || strings.Contains(body, "<b>Photos</b>") {
			t.Fatalf("incorrect login options/escaping (account=%t)", account)
		}
		c := w.Result().Cookies()
		if len(c) != 1 || c[0].Name != siteCSRF || !c[0].HttpOnly || c[0].Domain != "" || c[0].Path != loginPath {
			t.Fatalf("cookie scoping")
		}
		if !strings.Contains(body, svc.formToken(c[0].Value, site, path)) {
			t.Fatal("missing bound form token")
		}
	}
}

func TestPasswordFormBinding(t *testing.T) {
	svc := &Service{formKey: []byte(randomValue())}
	site := store.Site{ID: 2, Enabled: true, PublicURL: "http://a.home", Policy: "allowlist", PasswordAuth: true}
	cookieValue := randomValue()
	send := func(host, origin, path, browser, token string) int {
		form := url.Values{"csrf_token": {token}, "password": {"test-only"}, "return": {path}}
		r := httptest.NewRequest(http.MethodPost, "http://"+host+loginPath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		r.AddCookie(&http.Cookie{Name: siteCSRF, Value: browser})
		w := httptest.NewRecorder()
		if svc.Allow(w, r, site) {
			t.Fatal("form forwarded to upstream")
		}
		return w.Code
	}
	token := svc.formToken(cookieValue, site, "/app")
	for _, got := range []int{
		send("a.home", "http://other.home", "/app", cookieValue, token),
		send("other.home", "http://other.home", "/app", cookieValue, token),
		send("a.home", "http://a.home", "/app", randomValue(), token),
		send("a.home", "http://a.home", "/changed", cookieValue, token),
		send("a.home", "http://a.home", "/app", cookieValue, ""),
	} {
		if got != 403 {
			t.Fatalf("expected form rejection, got %d", got)
		}
	}
	other := site
	other.ID = 4
	if token == svc.formToken(cookieValue, other, "/app") {
		t.Fatal("form signature not scoped to site")
	}
}

func TestUnsafeReturnPaths(t *testing.T) {
	for _, bad := range []string{"https://other.home/", "//other.home", "/\\other.home", "/%2fother.home", "/_gateway/login", "/_gateway/oidc/callback?code=abc", "/%0d%0a"} {
		if got := returnPath(bad); got != "/" {
			t.Errorf("returnPath(%q) = %q", bad, got)
		}
	}
}

func TestPermissionErrorProvidesPasswordAlternative(t *testing.T) {
	w := httptest.NewRecorder()
	siteError(w, store.Site{PasswordAuth: true}, "/albums?q=1", 403, "没有站点访问权限", "当前账户没有访问权限。")
	if w.Code != 403 || !strings.Contains(w.Body.String(), "使用独立密码登录") || !strings.Contains(w.Body.String(), loginURL(loginPath, "/albums?q=1")) {
		t.Fatalf("missing alternative: %s", w.Body.String())
	}
}
