package console

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestLoginFormSharesUsernameWithPasskeys(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	if err := renderer.Render(page, 200, "login.html", map[string]any{"username": "reader"}); err != nil {
		t.Fatal(err)
	}
	body := page.Body.String()
	if strings.Count(body, `name="username"`) != 1 || strings.Contains(body, `<select`) {
		t.Fatal("login must present one username field and no mode selector")
	}
	form := regexp.MustCompile(`(?s)<form\b[^>]*action="/login"[^>]*>.*?</form>`).FindString(body)
	if !strings.Contains(form, `value="reader"`) || !strings.Contains(form, `name="password"`) || !strings.Contains(form, `data-passkey-begin="/passkeys/login/begin"`) {
		t.Fatal("password and Passkey login must share the prefilled account form")
	}
	buttons := regexp.MustCompile(`<button\b[^>]*>`).FindAllString(form, -1)
	if len(buttons) != 3 || !strings.Contains(buttons[0], `type="submit"`) ||
		!strings.Contains(buttons[1], `data-passkey-mode="named"`) || !strings.Contains(buttons[2], `data-passkey-mode="discoverable"`) {
		t.Fatal("expected password login followed by named and username-free Passkey controls")
	}
	for _, button := range buttons[1:] {
		if !strings.Contains(button, `type="button"`) {
			t.Fatal("Passkey controls must not capture the default password form submission")
		}
	}
}

func TestEmbeddedTemplates(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	user := store.User{ID: 4, Username: "owner", Role: "admin", Enabled: true}
	site := store.Site{ID: 7, Name: "<unsafe>", AllowedUserIDs: []int64{4}, AllowedUsernames: []string{"reader"}, Aliases: []string{"http://alias.home:8080"}, UserAuth: true, PasswordAuth: true, Policy: "allowlist", ActivePasswordCount: 2, UpstreamHostMode: "custom", UpstreamHost: "service:8443", Enabled: true}
	ctx := map[string]any{"user": user, "users": []store.User{user}, "account": user, "sites": siteRows([]store.Site{site}), "site": site, "passwords": []passwordRow{{ID: 19, Name: "family"}}, "secret": "not-sent-on-edit", "action": "/sites/7", "csrf_token": "form-proof", "continue_path": "/oidc/authorize?state=abc&scope=openid"}
	ctx["misc"] = store.MiscSettings{}
	for page, parts := range map[string][]string{
		"login.html":       {`action="/login"`, "state=abc&amp;scope=openid"},
		"site.html":        {`name="allowed_user_ids" value="4" checked`, `value="custom" selected`, `value="service:8443"`, "/sites/7/passwords/19/reveal", "href=\"#user-access\"", "&lt;unsafe&gt;"},
		"sites.html":       {"/sites/7/edit", "/sites/7/delete", "&lt;unsafe&gt;", "<li>http://alias.home:8080</li>", "Host: service:8443", "指定用户（1）", "reader", "有效独立密码（2）"},
		"profile.html":     {"我的账户", "owner"},
		"users.html":       {"/users/4/edit", "管理员"},
		"user.html":        {`value="owner"`, "新密码"},
		"system-misc.html": {`action="/system/misc"`, `name="show_site_name_on_error">`, "错误页面显示站点名称"},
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

func TestUsernameOpensProfileOutsideMainNavigation(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"admin", "user"} {
		w := httptest.NewRecorder()
		err := renderer.Render(w, 200, "profile.html", map[string]any{
			"user": store.User{ID: 1, Username: "gateway-reader", Role: role, Enabled: true}, "section": "profile",
		})
		if err != nil {
			t.Fatal(err)
		}
		header, _, ok := strings.Cut(w.Body.String(), "</header>")
		if !ok || strings.Count(header, `href="/profile"`) != 1 || !strings.Contains(header, `aria-current="page">gateway-reader</a>`) {
			t.Fatalf("%s must reach the profile through the username", role)
		}
		if before, _, ok := strings.Cut(header, "</nav>"); ok && strings.Contains(before, `href="/profile"`) {
			t.Fatal("profile still appears in the main navigation")
		}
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

func TestSiteEditorSectionsAndHostModes(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ mode, label, host string }{
		{"upstream", "上游域名", "[2001:db8::7]:9443"},
		{"upstream_no_port", "上游域名（无端口）", "[2001:db8::7]"},
		{"request", "请求Host", "跟随请求域名"},
		{"request_no_port", "请求Host（无端口）", "跟随请求域名（无端口）"},
		{"custom", "自定义", "preview.test:81"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			site := store.Site{ID: 17, Policy: "allowlist", UserAuth: true, UpstreamURL: "https://[2001:db8::7]:9443/app", UpstreamHostMode: tc.mode, UpstreamHost: "preview.test:81"}
			if got := siteRows([]store.Site{site})[0].HostLabel; got != tc.host {
				t.Fatalf("list host %q; want %q", got, tc.host)
			}
			out := httptest.NewRecorder()
			if err := renderer.Render(out, 200, "site.html", map[string]any{"site": site, "action": "/sites/17"}); err != nil {
				t.Fatal(err)
			}
			html := out.Body.String()
			_, sidebar, _ := strings.Cut(html, `<nav aria-label="页面目录">`)
			nav, body, _ := strings.Cut(sidebar, "</nav>")
			sections := make(map[string]string)
			for _, key := range []string{"basic", "upstream", "user-access", "passwords", "identity-headers", "access-log"} {
				var linkFound, sectionFound bool
				_, nav, linkFound = strings.Cut(nav, `href="#`+key+`"`)
				_, body, sectionFound = strings.Cut(body, `<section id="`+key+`"`)
				if !linkFound || !sectionFound {
					t.Fatalf("missing or out-of-order section or navigation link %s", key)
				}
				sections[key], body, _ = strings.Cut(body, "</section>")
			}
			if !strings.Contains(nav, `form="site-settings"`) || !strings.Contains(nav, ">保存站点</button>") || strings.Count(html, ">保存站点</button>") != 1 {
				t.Fatal("expected one save button at the end of the sidebar")
			}
			for _, want := range []string{`name="visibility"`, `name="user_auth"`, `name="password_auth"`} {
				if !strings.Contains(sections["user-access"], want) {
					t.Errorf("missing access setting %q", want)
				}
			}
			basic := sections["basic"]
			if strings.Contains(basic, `name="policy"`) || !strings.Contains(sections["user-access"], `form="site-settings" name="policy"`) {
				t.Fatal("user authorization isn't in its own section")
			}
			for _, want := range []string{`name="upstream_url"`, `value="` + tc.mode + `" selected>` + tc.label} {
				if !strings.Contains(sections["upstream"], want) {
					t.Errorf("missing upstream setting %q", want)
				}
			}
		})
	}
}
