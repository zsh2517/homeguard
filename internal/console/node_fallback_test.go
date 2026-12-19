package console

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestNodeFallbackPage(t *testing.T) {
	render, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"", "v1", "v2"} {
		w := httptest.NewRecorder()
		node := store.GatewayNode{ID: 1, Name: "<edge>"}
		value := store.NodeFallback{HTTPURL: "http://web.test:8080", HTTPSAddr: "[::1]:8443", ProxyProtocol: protocol}
		err = render.Render(w, 200, "node-settings.html", map[string]any{
			"user": store.User{Username: "admin", Role: "admin"}, "csrf_token": "fixture",
			"node": node, "fallback": value, "section": "nodes", "saved": "fallback",
		})
		if err != nil {
			t.Fatal(err)
		}
		page := w.Body.String()
		for _, part := range []string{
			"节点回退设置已保存。", `action="/nodes/1/fallback"`, `name="csrf_token" value="fixture"`, "data-dirty-guard",
			`name="http_url" value="http://web.test:8080"`, `name="https_addr" value="[::1]:8443"`,
			`name="proxy_protocol"`, `<option value="` + protocol + `" selected>`,
			`/assets/nodes.js`, "X-Forwarded-For", "https_listen", "SNI", "PROXY protocol", "&lt;edge&gt;",
		} {
			if !strings.Contains(page, part) {
				t.Errorf("protocol %q missing %q", protocol, part)
			}
		}
		if strings.Count(page, `" selected>`) != 1 {
			t.Errorf("protocol %q has multiple selections", protocol)
		}
	}
}

func TestNodeFallbackForm(t *testing.T) {
	for _, tc := range []struct {
		httpURL, httpsAddr, protocol string
		want                         store.NodeFallback
	}{
		{"", "", "", store.NodeFallback{}},
		{"web.test:8080", " ", "v2", store.NodeFallback{HTTPURL: "http://web.test:8080"}},
		{"", "tls.test:443", "v1", store.NodeFallback{HTTPSAddr: "tls.test:443", ProxyProtocol: "v1"}},
		{"https://web.test", "tls.test:8443", "", store.NodeFallback{HTTPURL: "https://web.test", HTTPSAddr: "tls.test:8443"}},
	} {
		got := submittedNodeFallback(url.Values{"http_url": {tc.httpURL}, "https_addr": {tc.httpsAddr}, "proxy_protocol": {tc.protocol}})
		if err := got.Normalize(); err != nil || got != tc.want {
			t.Errorf("submitted %+v -> %+v, %v", tc, got, err)
		}
	}
}

func TestNodeFallbackRequiresLogin(t *testing.T) {
	handler, err := New(&store.Store{}, "http://home.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range []string{"settings", "fallback"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/nodes/1/"+page, nil))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?continue=%2Fnodes%2F1%2F"+page {
			t.Errorf("unexpected redirect %d %q", w.Code, w.Header().Get("Location"))
		}
	}
}
