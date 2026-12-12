package integration

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestSiteAccessPreferences(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	control, _ := startServer(t, exe, false)
	admin := browser(t)
	var me account
	login := request(t, admin, "POST", control+"/api/login", map[string]string{
		"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD"),
	}, 200)
	if err := json.Unmarshal(login.body, &me); err != nil || me.ID == 0 {
		t.Fatal("missing admin fixture", err)
	}
	tag := "acl-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	origin := "http://" + tag + ".test"
	alias := "http://" + tag + "-alias.test"
	ids := []int64{me.ID}
	data := map[string]any{"name": tag, "public_url": origin, "upstream_url": control,
		"aliases": []string{alias}, "access_log_mode": "brief", "node_ids": []int64{1},
		"policy": "allowlist", "user_auth": true, "password_auth": true, "allowed_user_ids": ids}
	var saved struct {
		site
		UserAuth     bool `json:"user_auth"`
		PasswordAuth bool `json:"password_auth"`
	}
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", data, 201).body, &saved); err != nil || saved.ID == 0 {
		t.Fatal("failed to create test site", err)
	}
	path := fmt.Sprintf("/sites/%d", saved.ID)
	endpoint, edit := control+"/api"+path, control+path+"/edit"
	t.Cleanup(func() { request(t, admin, "DELETE", endpoint, nil, 204) })
	form := url.Values{"name": {tag}, "public_url": {origin}, "upstream_url": {control}, "enabled": {"on"},
		"visibility": {"private"}, "policy": {"authenticated"}, "user_auth": {"on"}, "password_auth": {"on"}}
	post := func() {
		t.Helper()
		page := request(t, admin, "GET", edit, nil, 200)
		submitForm(t, admin, page, control+path, form)
	}
	post()
	delete(data, "aliases")
	delete(data, "node_ids")
	delete(data, "access_log_mode")
	// Hidden choices in a stale form must not overwrite the stored private scope.
	form.Set("visibility", "public")
	form.Set("policy", "allowlist")
	form.Del("password_auth")
	post()
	form.Set("public_url", origin+"/path")
	for _, page := range []response{request(t, admin, "GET", edit, nil, 200), request(t, admin, "POST", control+path, form, 400)} {
		for _, pattern := range []string{
			`<input[^>]*name="user_auth"[^>]*\bchecked\b`,
			`<input[^>]*name="password_auth"[^>]*\bchecked\b`,
			`<option[^>]*value="authenticated"[^>]*\bselected\b`,
			fmt.Sprintf(`<input[^>]*name="allowed_user_ids"[^>]*value="%d"[^>]*\bchecked\b`, me.ID),
		} {
			if !regexp.MustCompile(pattern).Match(page.body) {
				t.Fatalf("missing retained private control %s", pattern)
			}
		}
	}
	// An old API client does not know the two method flags or the grant list.
	delete(data, "user_auth")
	delete(data, "password_auth")
	delete(data, "allowed_user_ids")
	if err := json.Unmarshal(request(t, admin, "PUT", endpoint, data, 200).body, &saved); err != nil ||
		!saved.UserAuth || !saved.PasswordAuth || !slices.Equal(saved.Allowed, ids) {
		t.Fatal("legacy client lost access settings", err)
	}
	form.Set("public_url", origin)
	form.Set("visibility", "private")
	// A failed legacy form submission must keep its draft and the stored scope
	// when the account method is disabled, including settings absent from the form.
	form.Set("public_url", origin+"/path")
	form.Set("policy", "authenticated")
	form.Set("password_auth", "on")
	form.Del("user_auth")
	retry := request(t, admin, "POST", control+path, form, 400)
	for _, pattern := range []string{
		`<form id="site-settings"[^>]*data-unsaved`,
		`<option value="allowlist" selected`,
		`<option value="brief" selected`,
		`name="node_ids" value="1" checked`,
		regexp.QuoteMeta(alias),
	} {
		if !regexp.MustCompile(pattern).Match(retry.body) {
			t.Fatalf("validation error did not restore %s", pattern)
		}
	}
	form.Set("public_url", origin)
	form.Set("policy", "allowlist")
	form.Set("user_auth", "on")
	form.Del("password_auth")
	// Active allowlist with no checked boxes explicitly clears the list.
	post()
	if err := json.Unmarshal(request(t, admin, "PUT", endpoint, data, 200).body, &saved); err != nil ||
		!saved.UserAuth || saved.PasswordAuth || len(saved.Allowed) != 0 {
		t.Fatal("explicit grant removal or password disable was ignored", err)
	}
}
