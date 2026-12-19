package console

import (
	"net/http/httptest"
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
				!strings.Contains(body, `id="permission-preview"`) || !strings.Contains(body, `id="grant-caution"`) {
				t.Fatal("unexpected inheritance picker or missing grant feedback")
			}
		})
	}
}
