package console

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestGrantEditorsKeepDirectAndGroupChoicesSeparate(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	// The paused account stays selectable in either editor but must be
	// identifiable as inactive when computing the effective policy.
	users := []store.User{{ID: 5, Username: "paused"}, {ID: 6, Username: "active", Enabled: true}}
	team := store.UserGroup{ID: 5, Name: "ops", UserIDs: []int64{5, 6}}
	group := store.SiteGroup{ID: 7, Name: "internal", Policy: "allowlist", UserAuth: true, AllowedUserIDs: []int64{5}, AllowedUserGroupIDs: []int64{5}}
	site := store.Site{SiteGroupID: 7, Policy: "public", UserAuth: true, AllowedUserIDs: []int64{5}, AllowedUserGroupIDs: []int64{5}}
	d := newDirectory(users, []store.UserGroup{team}, []store.SiteGroup{group})
	for page, editor := range map[string]any{"site.html": site, "site-group.html": group} {
		t.Run(page, func(t *testing.T) {
			w := httptest.NewRecorder()
			err := renderer.Render(w, 200, page, map[string]any{
				"users": users, "user_groups": d.groups, "site_groups": d.siteGroupRows(nil),
				"site": editor, "group_editor": page == "site-group.html",
			})
			if err != nil {
				t.Fatal(err)
			}
			body := w.Body.String()
			_, list, found := strings.Cut(body, `id="members"`)
			groups, individuals, split := strings.Cut(list, `id="grant-users"`)
			if !found || !split || !strings.Contains(groups, `data-users="5 6"`) ||
				!strings.Contains(groups, `form="site-settings" name="allowed_user_group_ids" value="5" checked`) ||
				!strings.Contains(individuals, `data-name="paused" data-disabled`) ||
				!strings.Contains(individuals, `form="site-settings" name="allowed_user_ids" value="5" checked`) {
				t.Fatal("missing direct or group choices, membership, or inactive state")
			}
			if strings.Contains(body, `name="site_group_id"`) != (page == "site.html") ||
				strings.Contains(body, `name="path_allowlist"`) != (page == "site.html") ||
				!strings.Contains(body, `id="permission-preview"`) || !strings.Contains(body, `id="grant-caution"`) {
				t.Fatal("unexpected inheritance picker or missing grant feedback")
			}
		})
	}
}

func TestSitePathAllowlistDraft(t *testing.T) {
	form := url.Values{
		"name": {"example"}, "public_url": {"https://app.test"}, "upstream_url": {"https://origin.test"},
		"visibility": {"private"}, "policy": {"allowlist"}, "password_auth": {"on"},
	}
	for _, id := range []int64{0, 8} {
		for _, raw := range []string{"^/health$\r\n^/api/member/pricing$", ""} {
			form.Set("path_allowlist", raw)
			site, err := submittedSite(form, id)
			if err != nil || !site.PathAllowlistSet || site.PathAllowlist != raw {
				t.Fatalf("site %d: failed to record explicit path allowlist %q: %v", id, raw, err)
			}
		}
	}
	form.Del("path_allowlist")
	if site, err := submittedSite(form, 8); err != nil || site.PathAllowlistSet {
		t.Fatal("old form must preserve the configured allowlist")
	}
	const bad = "^/health$\n^/admin["
	form.Set("path_allowlist", bad)
	site, err := submittedSite(form, 8)
	if err != nil {
		t.Fatal(err)
	}
	normalized := site
	err = normalized.Normalize("control.test")
	if err == nil {
		t.Fatal("accepted invalid regex")
	}
	msg, field := siteValidationError(err)
	if field != "path_allowlist" || !strings.Contains(msg, "2") || site.PathAllowlist != bad {
		t.Fatalf("expected field and line for invalid rule, got %s %s", field, msg)
	}
}

func TestSitePathAllowlistEditor(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	render := func(page string, data map[string]any) string {
		t.Helper()
		w := httptest.NewRecorder()
		if err := renderer.Render(w, 200, page, data); err != nil {
			t.Fatal(err)
		}
		return w.Body.String()
	}
	const rules = "^/health$\n^/a&b$"
	site := store.Site{ID: 8, PathAllowlist: rules}
	if !strings.Contains(render("sites.html", map[string]any{"sites": siteRows([]store.Site{site})}), "/sites/8/edit#path-allowlist") {
		t.Fatal("missing link to existing anonymous paths")
	}
	body := render("site.html", map[string]any{"site": site})
	if !strings.Contains(body, `<textarea form="site-settings" name="path_allowlist"`) ||
		!strings.Contains(body, "^/health$\n^/a&amp;b$</textarea>") {
		t.Fatal("path allowlist missing or not escaped")
	}
	copyPage := render("site.html", map[string]any{
		"site": store.Site{Copy: &store.SiteCopy{SourceID: 8}}, "copying": true, "open_copy": true, "copy_path_allowlist": rules,
	})
	if !strings.Contains(copyPage, `<input type="checkbox" data-fields="path_allowlist" data-rules="^/health$`) ||
		!strings.Contains(copyPage, `placeholder="^/api/member/pricing$"></textarea>`) {
		t.Fatal("copying public paths must be opt-in")
	}
}
