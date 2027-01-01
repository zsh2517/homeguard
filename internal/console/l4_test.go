package console

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/l4"
	"homelab-gateway/internal/store"
)

func TestL4ConsoleNavigation(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	c := console{renderer: renderer}
	admin := store.User{Role: "admin", Username: "tester"}
	for _, tc := range []struct{ path, section, button string }{
		{"/l4", "list", "配置节点"},
		{"/l4/features", "features", "新增特征"},
	} {
		out := httptest.NewRecorder()
		c.l4Page(out, httptest.NewRequest(http.MethodGet, tc.path, nil), admin)
		if out.Code != 200 {
			t.Fatal(out.Code, out.Body.String())
		}
		html := out.Body.String()
		for _, part := range []string{
			"网站管理", "节点与四层网关", "四层网关", "首包特征管理",
			"服务器证书", "客户端证书", "CA 证书", "信任证书", "/certificates/domains", "/certificates/providers",
			"data-l4=\"" + tc.section + "\"", "href=\"" + tc.path + "\" aria-current=\"page\"",
			"/assets/l4-model.js", "/assets/l4-editor.js", "/assets/l4.js", tc.button,
		} {
			if !strings.Contains(html, part) {
				t.Errorf("%s missing %q", tc.path, part)
			}
		}
		if strings.Contains(html, ">网关管理<") || !strings.Contains(out.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Error("unexpected navigation or script policy")
		}
	}
	out := httptest.NewRecorder()
	if err := renderer.Render(out, 200, "node-settings.html", map[string]any{
		"node": store.GatewayNode{ID: 7, Name: "<edge>"}, "user": admin, "csrf_token": "fixture", "fallback": store.NodeFallback{},
	}); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"href=\"#l4\"", "监听器与链路图", "/nodes/7/l4", "/l4?node_id=7", "保存链路", "/nodes/7/fallback", "&lt;edge&gt;", "data-discard-paused", "清除已暂停配置"} {
		if !strings.Contains(out.Body.String(), part) {
			t.Errorf("missing %q", part)
		}
	}
	out = httptest.NewRecorder()
	if err := renderer.Render(out, 200, "profile.html", map[string]any{"user": store.User{Role: "user", Username: "reader"}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.Body.String(), "href=\"/l4") || strings.Contains(out.Body.String(), "href=\"/pki/") {
		t.Fatal("non-admin navigation exposes management")
	}
}

func TestL4ConsoleRoutesAndCSRF(t *testing.T) {
	h, err := New(&store.Store{}, "http://home.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/l4", "/l4/features", "/l4/config"} {
		out := httptest.NewRecorder()
		h.ServeHTTP(out, httptest.NewRequest(http.MethodGet, path, nil))
		if out.Code != http.StatusSeeOther || !strings.HasPrefix(out.Header().Get("Location"), "/login") {
			t.Errorf("unauthenticated access to %s returned %d", path, out.Code)
		}
	}
	for _, path := range []string{"/l4?node_id=7", "/l4/features", "/nodes/7/settings?listen=%3A443&position=tls.1", "/pki/ca/4"} {
		if got, ok := continuation(path); !ok || got != path {
			t.Errorf("lost login return path %s", path)
		}
	}
	for _, path := range []string{"/l4/config", "/nodes/7/l4", "/pki/ca/3/delete"} {
		if _, ok := continuation(path); ok {
			t.Errorf("accepted non-page continuation %s", path)
		}
	}
	for _, path := range []string{"/nodes/7/l4", "/l4/features"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("config=&revision=1"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		if out.Code != http.StatusForbidden {
			t.Errorf("missing CSRF accepted at %s: %d", path, out.Code)
		}
	}
	for _, path := range []string{"/assets/l4-model.js", "/assets/l4-editor.js", "/assets/l4.js"} {
		out := httptest.NewRecorder()
		h.ServeHTTP(out, httptest.NewRequest(http.MethodGet, path, nil))
		if out.Code != 200 || out.Body.Len() == 0 || !strings.HasPrefix(out.Header().Get("Content-Type"), "text/javascript") {
			t.Errorf("missing %s", path)
		}
	}
}

func TestL4SnapshotForm(t *testing.T) {
	node := l4.Policy{HTTP: ":80", HTTPS: ":443", MoreHTTPS: true}.Defaults()
	node.Listeners[1].TLS = append(node.Listeners[1].TLS, l4.Rule{Action: "forward", SNI: "service.example.com", ALPN: []string{"mqtt"}, Target: &l4.Target{Address: "[::1]:8883"}})
	body, err := json.Marshal(node)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		rev, raw string
		valid    bool
	}{
		{"4", string(body), true}, {"", string(body), false}, {"-1", string(body), false},
		{"4", "null", false}, {"4", "{}{}", false}, {"4", "[]", false},
		{"4", "{\"listeners\":[],\"allowed_ports\":\"1-65535\"}", false},
		{"4", "{\"listeners\":[{\"key\":\"no\"}]}", false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/nodes/1/l4", nil)
		r.PostForm = url.Values{"config": {tc.raw}, "revision": {tc.rev}}
		out := httptest.NewRecorder()
		var got l4.Config
		rev, valid := readL4Form(out, r, &got)
		if valid != tc.valid || !valid && out.Code != 400 {
			t.Errorf("bad response to %q: %d", tc.raw, out.Code)
		}
		if valid && (rev != 4 || got.Listeners[1].TLS[0].Action != "homeguard-https" || got.Listeners[1].TLS[1].ALPN[0] != "mqtt") {
			t.Fatal("revision/order changed")
		}
	}
}

func TestL4FormSizeIsScoped(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, large := range []bool{false, true} {
		data := url.Values{"csrf_token": {token}, "config": {strings.Repeat("f", 257<<10)}}
		r := httptest.NewRequest(http.MethodPost, "/nodes/1/l4", strings.NewReader(data.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		out := httptest.NewRecorder()
		if large {
			if !checkFormLimit(out, r, 4<<20) {
				t.Fatal("large editor form rejected")
			}
		} else if checkForm(out, r) || out.Code != http.StatusRequestEntityTooLarge {
			t.Fatal("ordinary form limit changed")
		}
	}
}
