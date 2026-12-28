package console

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/store"
)

func TestRequestLogFilters(t *testing.T) {
	f, err := requestFilters(url.Values{
		"status": {"4XX"}, "ip": {"10.1.0.0/16"}, "site_id": {"1"}, "node_id": {"2"}, "site": {"NAS.test"},
		"from": {"2026-09-01T01:00"}, "until": {"2026-09-01T01:00"}, "session": {"abc"}, "request_method": {"POST"},
	})
	if err != nil || f.Status != "4xx" || f.IP != "10.1.0.0/16" || f.SiteID != 1 || f.NodeID != 2 || f.Site != "nas.test" ||
		f.Until.Sub(f.From) != time.Minute || f.SessionRef != "abc" || f.Method != "POST" || f.Page != 1 {
		t.Fatalf("bad filters %+v %v", f, err)
	}
	for _, q := range []url.Values{{"site_id": {"0"}}, {"node_id": {"1 OR 1=1"}}, {"status": {"60x"}}, {"status": {"999"}}, {"ip": {"bad"}}, {"ip": {"fe80::1%eth0"}}} {
		if _, err := requestFilters(q); err == nil {
			t.Errorf("accepted bad filter %v", q)
		}
	}
}

func TestRequestLogRoutesRequireLogin(t *testing.T) {
	h, err := New(&store.Store{}, "http://control.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/access-logs", "/access-logs/cleanup"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 303 || w.Header().Get("Location") != "/login?continue="+url.QueryEscape(path) {
			t.Errorf("unauthenticated %s returned %d", path, w.Code)
		}
	}
}

func TestRequestLogTemplateAndCleanup(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	admin := store.User{Username: "owner", ID: 1, Role: "admin"}
	row := accesslog.Row{SiteID: 1, NodeID: 2, Host: "nas.test", Entry: accesslog.Entry{
		Method: "GET", Path: "/reports", Query: "name=<script>alert(1)</script>", Status: 201,
		SessionRef: strings.Repeat("a", 32), AuthMethod: "password", PasswordID: 7, PasswordName: "read-only",
		AuthResult: "success", ResponseBytes: 2048, DurationUS: 14800,
	}}
	basic := presentRequest(row)
	exception := presentRequest(accesslog.Row{Entry: accesslog.Entry{AuthMethod: "public", AuthResult: "success", Reason: "path_allowlist"}})
	row.Details = &accesslog.Details{Upstream: "upstream.test", UpstreamStatus: 201, HeaderUS: 7300}
	w := httptest.NewRecorder()
	err = renderer.Render(w, 200, "access-logs.html", map[string]any{
		"user": admin, "section": "access-logs", "title": "访问日志", "filter": accesslog.Filter{},
		"entries": []requestLogEntry{basic, presentRequest(row), exception}, "methods": requestAuthMethods, "results": requestAuthResults,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := w.Body.String()
	for _, want := range []string{"快捷时间", "/access-logs/cleanup", "/audit?session=" + row.SessionRef, "read-only #7",
		"2.0 KiB", "14.8 ms", "7.3 ms", "GET nas.test/reports", "upstream.test", "&lt;script&gt;", "公开 · 放行 · 命中路径白名单"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "<script>alert(1)") || strings.Count(body, "upstream.test") != 1 {
		t.Fatal("unsafe or repeated detail")
	}
	c := console{renderer: renderer}
	for _, tc := range []struct {
		query  string
		status int
		want   string
	}{
		{"", 200, "make_interval(days =&gt; 90)"},
		{"&scope=basic&result=2xx", 200, "details IS NULL"},
		{"&scope=detailed&site_mode=id&site_id=7", 200, "details IS NOT NULL"},
		{"&scope=management", 400, ""}, {"&result=failure", 400, ""}, {"&result=2xx%20OR%201", 400, ""},
	} {
		w = httptest.NewRecorder()
		c.accessLogCleanup(w, httptest.NewRequest("GET", "/access-logs/cleanup?generate=1"+tc.query, nil), admin)
		body = w.Body.String()
		if w.Code != tc.status || !strings.Contains(body, "action=\"/access-logs/cleanup\"") || strings.Contains(body, "public.audit_events") ||
			strings.Contains(body, "DELETE FROM public.access_logs") != (tc.status == 200) ||
			(tc.want != "" && strings.Count(body, tc.want) != 2) {
			t.Errorf("unexpected cleanup guide %s, status %d", tc.query, w.Code)
		}
	}
}
