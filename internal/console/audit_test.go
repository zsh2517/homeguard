package console

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

func TestAuditFilterTimeAndSource(t *testing.T) {
	filters, err := auditFilters(url.Values{"from": {"2026-12-01T08:00"}, "until": {"2026-12-01T08:00"}, "ip": {"192.168.1.0/24"}, "site": {" APP.TEST "}, "page": {"2"}})
	if err != nil || filters.Site != "app.test" || filters.Page != 2 || filters.From.UTC().Hour() != 0 || filters.Until.Sub(filters.From) != time.Minute {
		t.Fatalf("unexpected filters: %+v, %v", filters, err)
	}
	for _, q := range []url.Values{{"page": {"0"}}, {"ip": {"office"}}, {"from": {"invalid"}}, {"from": {"2026-12-02T08:00"}, "until": {"2026-12-01T08:00"}}} {
		if _, err := auditFilters(q); err == nil {
			t.Errorf("accepted invalid filters: %v", q)
		}
	}
}

func TestAuditErrorAndEmptyPage(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	c := console{renderer: renderer}
	out := httptest.NewRecorder()
	c.auditPage(out, httptest.NewRequest("GET", "/audit?ip=invalid&path=nonempty", nil), store.User{Role: "admin"})
	body := out.Body.String()
	if out.Code != 400 || !strings.Contains(body, "请输入有效的 IP 或网段") || strings.Contains(body, "没有匹配的审计记录") ||
		!strings.Contains(body, `value="nonempty"`) || strings.Index(body, `value="nonempty"`) > strings.Index(body, `class="audit-advanced"`) {
		t.Fatal("validation errors must keep active filters visible, without reporting an empty query")
	}
	out = httptest.NewRecorder()
	if err := renderer.Render(out, 200, "audit.html", map[string]any{
		"filter": audit.Filter{Page: 40}, "prev": "/audit?through=5&page=39", "first": "/audit?through=5",
	}); err != nil {
		t.Fatal(err)
	}
	body = out.Body.String()
	if !strings.Contains(body, `href="/audit?through=5&amp;page=39">上一页`) ||
		!strings.Contains(body, `href="/audit?through=5">返回第一页`) || strings.Contains(body, "没有匹配的审计记录") {
		t.Fatal("past-end page should preserve navigation in the current audit window")
	}
}

func TestAuditSummaryAndDetails(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	f := audit.Filter{Kind: "site_access", Username: "reader", RequestMethod: "GET", RequestPath: "/media"}
	entries := []auditEntry{{
		Row:         audit.Row{Kind: "站点鉴权", Method: "站点会话", Site: "gallery.test", Username: "reader", Result: "失败", Reason: "access_denied", RequestMethod: "GET", RequestPath: "/media", RequestQuery: "a=<b>&c=1"},
		Explanation: auditExplanations["access_denied"],
	}}
	out := httptest.NewRecorder()
	if err := renderer.Render(out, 200, "audit.html", map[string]any{
		"filter": f, "advanced_count": advancedFilterCount(f), "entries": entries,
	}); err != nil {
		t.Fatal(err)
	}
	body := out.Body.String()
	for _, fragment := range []string{"高级筛选（已使用 1 项）", "<td>gallery.test<span", "站点拒绝访问", "<code>access_denied</code>", "<code>GET /media?a=&lt;b&gt;&amp;c=1</code>"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("missing audit detail %q", fragment)
		}
	}
}
