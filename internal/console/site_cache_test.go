package console

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestSiteCacheDraft(t *testing.T) {
	form := url.Values{
		"name": {"test"}, "public_url": {"https://app.test"}, "upstream_url": {"https://origin.test"},
		"visibility": {"private"}, "policy": {"allowlist"}, "user_auth": {"on"}, "allowed_user_ids": {"8"},
	}
	if site, err := submittedSite(form, 7); err != nil || site.CachePolicy != nil {
		t.Fatal("old form should leave the site's cache policy unchanged")
	}
	form.Set("cache_mode", "no_store")
	if site, err := submittedSite(form, 7); err != nil || site.CachePolicy == nil || site.CachePolicy.Mode != "no_store" || len(site.CachePolicy.Rules) != 0 {
		t.Fatal("explicitly clearing rules must persist")
	}
	form.Set("cache_mode", "media")
	form["cache_rule_pattern"] = []string{"^/private/", "^/preview/", "^/preview/thumb/"}
	form["cache_rule_mode"] = []string{"no_store", "custom", "force"}
	form["cache_rule_max_age"] = []string{"", "0", "99"}
	form["cache_rule_must_revalidate"] = []string{"2", "3"}
	for _, visibility := range []string{"public", "private"} {
		form.Set("visibility", visibility)
		site, err := submittedSite(form, 7)
		if err != nil || site.CachePolicy == nil || site.CachePolicy.Mode != "media" || len(site.CachePolicy.Rules) != 3 {
			t.Fatalf("draft %v, error %v", site.CachePolicy, err)
		}
		rows := site.CachePolicy.Rules
		if rows[0].Pattern != "^/private/" || !rows[1].MustRevalidate || rows[1].MaxAge != 0 ||
			rows[2].Mode != "force" || rows[2].MaxAge != 0 || rows[2].MustRevalidate {
			t.Fatalf("misaligned or hidden controls submitted: %+v", rows)
		}
	}
	checkError := func(want string) {
		t.Helper()
		draft, err := submittedSite(form, 7)
		if err == nil {
			err = draft.Normalize("control.test")
		}
		if err == nil || len(draft.AllowedUserIDs) != 1 || draft.CachePolicy == nil || len(draft.CachePolicy.Rules) != 3 {
			t.Fatalf("draft lost or invalid row accepted: %+v %v", draft, err)
		}
		if msg, field := siteValidationError(err); field != want {
			t.Errorf("error %q pointed to %q, want %q", msg, field, want)
		}
	}
	form["cache_rule_max_age"][1] = ""
	checkError("cache-age-2")
	form["cache_rule_max_age"][1] = "31536001"
	checkError("cache-age-2")
	form["cache_rule_max_age"][1] = "3600"
	form["cache_rule_pattern"][1] = "["
	checkError("cache-rule-2")
	form.Del("cache_rule_max_age")
	if _, err := submittedSite(form, 7); err == nil {
		t.Fatal("accepted a truncated list of cache settings")
	}
}

func TestSiteCachePolicyEditor(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	render := func(data map[string]any) string {
		t.Helper()
		w := httptest.NewRecorder()
		if err := renderer.Render(w, 200, "site.html", data); err != nil {
			t.Fatal(err)
		}
		return w.Body.String()
	}
	policy := &store.CachePolicy{Mode: "static", Rules: []store.CacheRule{
		{Mode: "follow", Pattern: "^/a&b$"},
		{Mode: "custom", Pattern: "^/api/", MaxAge: 123, MustRevalidate: true},
	}}
	page := render(map[string]any{"site": store.Site{CachePolicy: policy}})
	for _, text := range []string{
		`href="#cache-policy"`, `value="static" selected`, `value="^/a&amp;b$"`, `value="follow" selected`,
		`value="custom" selected`, `value="123"`, `name="cache_rule_must_revalidate" value="2" checked`,
	} {
		if !strings.Contains(page, text) {
			t.Errorf("cache editor missing %q", text)
		}
	}
	_, tmpl, _ := strings.Cut(page, `<template id="new-cache-rule">`)
	tmpl, _, _ = strings.Cut(tmpl, "</template>")
	if !strings.Contains(tmpl, `value="no_store" selected`) || strings.Contains(tmpl, "^/api/") {
		t.Error("new row template must not inherit the last rule")
	}
	page = render(map[string]any{
		"site": store.Site{Copy: &store.SiteCopy{SourceID: 7}}, "copying": true, "open_copy": true, "copy_cache_policy": policy,
	})
	_, active, _ := strings.Cut(page, `id="cache-policy"`)
	active, _, _ = strings.Cut(active, "</section>")
	if !strings.Contains(page, `type="checkbox" data-fields="cache_policy" data-mode="static"`) ||
		!strings.Contains(page, `value="^/a&amp;b$"`) || strings.Contains(active, "^/api/") || !strings.Contains(active, `value="no_store" selected`) {
		t.Error("copying cache settings must be opt-in")
	}
}
