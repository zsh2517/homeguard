package identity

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
	"homelab-gateway/internal/visitor"
)

func TestLoginChoicesAndReturnTarget(t *testing.T) {
	svc := &Service{formKey: []byte(randomValue())}
	for _, account := range []bool{true, false} {
		site := store.Site{ID: 3, Name: "<b>Photos</b>", Enabled: true, PublicURL: "http://photos.home:8000", Policy: "allowlist", UserAuth: account, PasswordAuth: true}
		path := "/album/deep?search=x%2Fy&page=2"
		w := httptest.NewRecorder()
		if svc.Admit(w, httptest.NewRequest("GET", site.PublicURL+path, nil), site) != nil || w.Code != 303 {
			t.Fatalf("initial decision: %d", w.Code)
		}
		login, err := url.Parse(w.Header().Get("Location"))
		if err != nil || login.Path != loginPath || login.Query().Get("return") != path || login.Host != "" || login.Scheme != "" {
			t.Fatalf("unexpected redirect: %v", login)
		}
		w = httptest.NewRecorder()
		if svc.Admit(w, httptest.NewRequest("GET", site.PublicURL+login.String(), nil), site) != nil || w.Code != 200 {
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
		if svc.Admit(w, r, site) != nil {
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

func TestAccountFlowRequiresRegisteredOrigin(t *testing.T) {
	site := store.Site{PublicURL: "http://photos.home:80"}
	for _, test := range []struct {
		host  string
		match bool
	}{{"photos.home", true}, {"PHOTOS.HOME:80", true}, {"photos.home:8080", false}, {"other.home", false}} {
		if siteOriginMatches(httptest.NewRequest(http.MethodGet, "http://"+test.host+CallbackPath, nil), site) != test.match {
			t.Errorf("unexpected origin match for %s", test.host)
		}
	}
	browser := randomValue()
	alias := site
	alias.PublicURL = "http://alias.home"
	nonDefault := store.Site{PublicURL: "http://photos.home:8080"}
	request := httptest.NewRequest(http.MethodGet, nonDefault.PublicURL+CallbackPath, nil)
	request.Host = "photos.home:8080:80"
	if siteOriginMatches(request, nonDefault) {
		t.Fatal("accepted malformed host")
	}
	if flowBinding(site, browser) == flowBinding(alias, browser) || flowBinding(site, browser) == flowBinding(site, randomValue()) {
		t.Fatal("flow is not bound to both browser and active site origin")
	}
}

func TestUnsafeReturnPaths(t *testing.T) {
	for _, bad := range []string{"https://other.home/", "//other.home", "/\\other.home", "/%2fother.home", "/_gateway/login", "/_gateway/oidc/callback?code=abc", "/x/%2e%2e/_gateway/login/account", visitor.ScriptPath, "/%0d%0a"} {
		if got := returnPath(bad); got != "/" {
			t.Errorf("returnPath(%q) = %q", bad, got)
		}
	}
	for _, path := range []string{"/_gateway/docs", "/_gateway/login/faq?q=%2F&x=y", "/gallery?album=a%2Fb&sort=desc"} {
		if got := returnPath(path); got != path {
			t.Errorf("returnPath(%q) = %q", path, got)
		}
	}
}

func TestSiteLoginBehindTLSProxy(t *testing.T) {
	svc := &Service{formKey: []byte(randomValue())}
	for _, tc := range []struct {
		registered, host, forwarded string
		secure                      bool
	}{
		{"http://photos.home", "photos.home", "https", false},
		{"https://photos.home:443", "photos.home", "http", true},
		{"https://photos.home", "PHOTOS.HOME:443", "", true},
		{"https://photos.home:8443", "photos.home:8443", "https", true},
	} {
		t.Run(tc.registered, func(t *testing.T) {
			site := store.Site{ID: 2, PublicURL: tc.registered, Enabled: true, Policy: "allowlist", PasswordAuth: true}
			req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+loginPath, nil)
			req.Header.Set("X-Forwarded-Proto", tc.forwarded)
			w := httptest.NewRecorder()
			svc.Admit(w, req, site)
			cookies := w.Result().Cookies()
			if w.Code != 200 || len(cookies) != 1 || cookies[0].Name != siteCSRF || cookies[0].Secure != tc.secure {
				t.Fatalf("login form status %d, cookies %v", w.Code, cookies)
			}
			site.Policy = "public"
			const dest = "/albums//2020/a%2Fb?q=x%2Fy"
			req.URL.RawQuery = url.Values{"return": {dest}}.Encode()
			w = httptest.NewRecorder()
			svc.Admit(w, req, site)
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != dest {
				t.Fatalf("return redirect %d %q", w.Code, w.Header().Get("Location"))
			}
		})
	}
}

func TestPrivateSiteInterstitialMethodsAndProbe(t *testing.T) {
	svc := &Service{issuer: "http://control.home:9000", formKey: []byte(randomValue())}
	for _, tc := range []struct {
		name                       string
		account, password, checked bool
	}{
		{"accounts", true, false, false}, {"passwords", false, true, false}, {"both", true, true, false}, {"completed", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := store.Site{ID: 42, Enabled: true, Name: "Docs", PublicURL: "http://docs.home", Policy: "allowlist", UserAuth: tc.account, PasswordAuth: tc.password}
			dest := "/_gateway/user-content?q=x%2Fy&other=2"
			state := loginState{checked: tc.checked}
			page := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, site.PublicURL+state.location(loginPath, dest), nil)
			if svc.Admit(page, req, site) != nil || page.Code != 200 {
				t.Fatalf("login status %d", page.Code)
			}
			body := page.Body.String()
			for needle, want := range map[string]bool{
				"使用账户登录": tc.account, "使用独立密码登录": tc.password, svc.issuer + "/oidc/account-status?site_id=42": tc.account && !tc.checked,
				"prompt=none": tc.account && !tc.checked, `name="checked" value="1"`: tc.password && tc.checked,
			} {
				if strings.Contains(body, needle) != want {
					t.Errorf("rendered %q = %v, want %v", needle, !want, want)
				}
			}
			if !tc.password && len(page.Result().Cookies()) != 0 {
				t.Fatal("account-only page issued a password form cookie")
			}
		})
	}
}

func TestSilentReturnPreservesPasswordAndPermissionFeedback(t *testing.T) {
	site := store.Site{ID: 7, Enabled: true, UserAuth: true, PasswordAuth: true, PublicURL: "http://photos.home", Policy: "authenticated"}
	svc := &Service{issuer: "http://control.home", formKey: []byte(randomValue())}
	path := "/photo?album=2&sort=asc"
	state := loginState{notice: "password_expired", outcome: "denied", checked: true}
	rec := httptest.NewRecorder()
	svc.Admit(rec, httptest.NewRequest(http.MethodGet, site.PublicURL+state.location(loginPath, path), nil), site)
	body := rec.Body.String()
	if rec.Code != 403 || !strings.Contains(body, "密码已过期") || !strings.Contains(body, "没有访问此站点的权限") || strings.Contains(body, "data-probe=") || !strings.Contains(body, "切换账户登录") || !strings.Contains(body, "使用独立密码登录") {
		t.Fatal("silent return did not preserve explanations and manual methods")
	}
	bad := loginState{notice: "untrusted", outcome: "<details>"}
	if bad.location(loginPath, path) != loginURL(loginPath, path) {
		t.Fatal("unknown hints forwarded")
	}
}

func TestPermissionErrorProvidesPasswordAlternative(t *testing.T) {
	w := httptest.NewRecorder()
	siteError(w, store.Site{PasswordAuth: true}, "/albums?q=1", 403, "没有站点访问权限", "当前账户没有访问权限。")
	if w.Code != 403 || !strings.Contains(w.Body.String(), "使用独立密码登录") || !strings.Contains(w.Body.String(), loginURL(loginPath, "/albums?q=1")) {
		t.Fatalf("missing alternative: %s", w.Body.String())
	}
}
