package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/store"
)

func TestControlIngressRequiresLocalSELF(t *testing.T) {
	cfg := gatewayConfig{Control: &controlConfig{SelfToken: "self"}, Gateway: &nodeConfig{ControlToken: "self"}}
	if on, issue := cfg.controlIngress(); on || issue != "" {
		t.Fatal("control ingress must be opt-in")
	}
	cfg.Control.AccessInGateway = true
	if on, issue := cfg.controlIngress(); !on || issue != "" {
		t.Fatal("co-located SELF unavailable")
	}
	for _, node := range []*nodeConfig{nil, {ControlToken: "remote"}, {}} {
		cfg.Gateway = node
		if on, issue := cfg.controlIngress(); on || issue == "" {
			t.Fatal("missing warning for incompatible gateway")
		}
	}
}

func TestControlPortSurvivesGatewayBindFailure(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfg := gatewayConfig{
		Control: &controlConfig{Listen: "127.0.0.1:0"},
		Gateway: &nodeConfig{Listen: busy.Addr().String(), HTTPSListen: busy.Addr().String()},
	}
	ls, issues, err := bindListeners(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ls.close()
	if len(issues) != 2 || len(ls) != 3 || ls[0] == nil || ls[1] != nil || ls[2] != nil {
		t.Fatalf("public port failures were not isolated: %v", issues)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	go func() { done <- serveListeners(ctx, ls, []http.Handler{handler, nil, nil}, true, nil, nil, nil, nil) }()
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + ls[0].Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("unreachable control listener: %d", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cfg.Control = nil
	if _, _, err := bindListeners(cfg); err == nil {
		t.Fatal("standalone gateway hid startup failure")
	}
}

func TestControlRouteBypassesSiteAdmission(t *testing.T) {
	site := store.Site{ID: 2, IsControl: true, Enabled: true, RequestLogMode: "detailed"}
	d := newDataPlane(func(context.Context, string) (store.Site, error) { return site, nil }, nil, nil)
	visit := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://guard.test/login?context=private-value", nil)
		r.Header.Set("Referer", "https://private.test/account")
		r.AddCookie(&http.Cookie{Name: store.ControlCookie, Value: "session"})
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		return w
	}
	if w := visit(); w.Code != 503 {
		t.Fatal("gateway without a local handler used a control route")
	}
	var entries []accesslog.Entry
	d.requestLog = func(_ int64, _ string, entry accesslog.Entry) { entries = append(entries, entry) }
	d.control = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(store.ControlCookie); err != nil || c.Value != "session" || r.URL.Query().Get("context") != "private-value" {
			t.Fatal("controller did not receive original request")
		}
		http.SetCookie(w, &http.Cookie{Name: "hg_console_csrf", Value: "csrf"})
		w.WriteHeader(401)
	})
	if w := visit(); w.Code != 401 || !strings.Contains(w.Header().Get("Set-Cookie"), "hg_console_csrf=csrf") {
		t.Fatal("lost control-plane response")
	}
	site.RequestLogMode = "off"
	visit()
	if len(entries) != 1 || entries[0].Query != "" || entries[0].Referer != "" || entries[0].Status != 401 || entries[0].Details == nil || entries[0].AuthMethod != "public" {
		t.Fatalf("unexpected access log: %+v", entries)
	}
}
