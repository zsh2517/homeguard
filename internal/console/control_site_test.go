package console

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestControlSiteForm(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	site := store.Site{ID: 42, Name: "HomeGuard", IsControl: true, Policy: "public", Enabled: true,
		Domain: "guard.test", PublicURL: "https://guard.test", Aliases: []string{"https://alias.test"}, RequestLogMode: "basic",
		UpstreamURL: "internal://control", NodeIDs: []int64{store.SelfNodeID}}
	admin := store.User{Role: "admin"}
	c := console{renderer: renderer, origin: "https://issuer.test", nodes: NodeOptions{ControlSiteIssue: "端口不可用"}}
	editor := func(form url.Values, status int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/sites/42/edit", nil)
		if form != nil {
			r = httptest.NewRequest(http.MethodPost, "/sites/42", nil)
			r.PostForm = form
		}
		w := httptest.NewRecorder()
		c.controlSiteForm(w, r, admin, site)
		if w.Code != status {
			t.Fatalf("editor status = %d, want %d", w.Code, status)
		}
		return w.Body.String()
	}
	body := editor(nil, 200)
	for _, value := range []string{`action="/sites/42"`, `name="csrf_token"`, `name="public_url"`, `name="aliases"`, "https://alias.test",
		`name="request_log_mode"`, `value="basic" selected`, "/sites/42/https", "/access-logs?site_id=42", "https://issuer.test",
		"control.access_in_gateway", "端口不可用"} {
		if !strings.Contains(body, value) {
			t.Errorf("control editor missing %q", value)
		}
	}
	for _, name := range []string{"enabled", "visibility", "policy", "site_group_id", "allowed_user_ids", "password_auth", "user_auth", "path_allowlist", "cache_mode", "cache_rule_pattern", "access_log_mode", "upstream_url", "node_ids", "identity_headers_enabled"} {
		if strings.Contains(body, `name="`+name+`"`) {
			t.Errorf("editor exposed %s", name)
		}
		if _, err := submittedControlSite(url.Values{name: {"1"}}, site); err == nil {
			t.Errorf("control editor accepted %s", name)
		}
	}
	form := url.Values{"public_url": {"https://new.test"}, "aliases": {"https://one.test\r\n\nhttps://two.test "}, "request_log_mode": {"detailed"}}
	draft, err := submittedControlSite(form, site)
	if err != nil || !draft.Enabled || draft.PublicURL != "https://new.test" || draft.RequestLogMode != "detailed" || strings.Join(draft.Aliases, ",") != "https://one.test,https://two.test" {
		t.Fatalf("control draft = %+v, err %v", draft, err)
	}
	form.Set("aliases", "https://one.test\nhttps://two.test/path")
	if failure := editor(form, 400); !strings.Contains(failure, "第 2 个附加入口有误") || !strings.Contains(failure, `value="detailed" selected`) {
		t.Error("invalid alias must mark the field and preserve the draft")
	}

	rows := siteRows([]store.Site{site, {ID: 8, Name: "普通站点"}})
	rows[0].NodeNames = []string{"SELF"}
	w := httptest.NewRecorder()
	if err := renderer.Render(w, 200, "sites.html", map[string]any{"user": admin, "sites": rows}); err != nil {
		t.Fatal(err)
	}
	list := w.Body.String()
	for _, value := range []string{"控制面", "本机控制面", "公开", "SELF", "/sites/42/edit", "/sites/42/https", "/access-logs?site_id=42", "/audit?site_id=42", "/sites/8/copy", "/sites/8/delete"} {
		if !strings.Contains(list, value) {
			t.Errorf("site list missing %q", value)
		}
	}
	for _, value := range []string{"internal://control", "/sites/42/copy", "/sites/42/delete"} {
		if strings.Contains(list, value) {
			t.Errorf("site list exposed %q", value)
		}
	}

	site.Domain, site.PublicURL, site.Aliases, site.Enabled = "", "", nil, false
	w = httptest.NewRecorder()
	if err := renderer.Render(w, 200, "sites.html", map[string]any{"user": admin, "sites": siteRows([]store.Site{site})}); err != nil {
		t.Fatal(err)
	}
	list = w.Body.String()
	if !strings.Contains(list, "设置入口地址") || strings.Contains(list, `id="entry-42"`) || strings.Contains(list, "/sites/42/https") {
		t.Error("control site without an address must prompt for setup before enabling links")
	}
}
