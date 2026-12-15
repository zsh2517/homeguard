package integration

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"homelab-gateway/internal/store"
)

// Exercise the HTTP administration and OIDC flows against the gateway binary.
// Start with no local account login: it must come entirely from the site group.
func TestGroupAdmissionAndManagement(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	control, port := startServer(t, exe, false)
	tag := "team-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	admin, member, guest := browser(t), browser(t), browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	create := func(path string, body any) int64 {
		t.Helper()
		var saved struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(request(t, admin, "POST", control+"/api"+path, body, 201).body, &saved); err != nil || saved.ID == 0 {
			t.Fatal("create", path, err)
		}
		return saved.ID
	}
	number := func(id int64) string { return strconv.FormatInt(id, 10) }
	uid := create("/users", account{Username: tag, Password: tag, Role: "user", Enabled: true})
	userURL := control + "/api/users/" + number(uid)
	t.Cleanup(func() { request(t, admin, "DELETE", userURL, nil, 204) })
	groupID := create("/user-groups", map[string]any{"name": tag, "user_ids": []int64{uid}})
	userPath := "/user-groups/" + number(groupID)
	userGroupURL := control + "/api" + userPath
	t.Cleanup(func() { request(t, admin, "DELETE", userGroupURL, nil, 204) })
	request(t, admin, "POST", control+"/api/user-groups", map[string]any{"name": tag}, 409)
	request(t, admin, "PUT", userGroupURL, map[string]any{"name": tag, "user_ids": []int64{uid, uid}}, 400)
	var profile store.User
	if err := json.Unmarshal(request(t, admin, "PUT", userURL, account{Username: tag, Role: "user", Enabled: true}, 200).body, &profile); err != nil || !slices.Equal(profile.UserGroupIDs, []int64{groupID}) {
		t.Fatal("legacy user edit lost groups", err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, tag) }))
	t.Cleanup(up.Close)
	domain := tag + ".test"
	origin := fmt.Sprintf("http://%s:%d", domain, port)
	target := origin + "/members"
	local := map[string]any{"name": tag, "public_url": origin, "upstream_url": up.URL, "policy": "allowlist", "user_auth": false, "password_auth": true}
	id := create("/sites", local)
	siteURL := control + "/api/sites/" + number(id)
	t.Cleanup(func() { request(t, admin, "DELETE", siteURL, nil, 204) })
	group := map[string]any{"name": tag, "policy": "allowlist", "user_auth": true, "password_auth": true, "allowed_user_group_ids": []int64{groupID}, "site_ids": []int64{id}}
	sgID := create("/site-groups", group)
	sgPath := "/site-groups/" + number(sgID)
	sgURL := control + "/api" + sgPath
	deleted := false
	t.Cleanup(func() {
		if !deleted {
			request(t, admin, "DELETE", sgURL, nil, 204)
		}
	})
	request(t, admin, "POST", control+"/api/site-groups", map[string]any{"name": tag + "-other", "policy": "public", "site_ids": []int64{id}}, 400)
	var saved store.Site
	if err := json.Unmarshal(request(t, admin, "PUT", siteURL, local, 200).body, &saved); err != nil || saved.SiteGroupID != sgID || saved.UserAuth {
		t.Fatal("legacy site edit changed local or inherited permissions", err)
	}
	for _, path := range []string{"/user-groups", "/site-groups", "/sites?group=" + number(sgID), "/sites/" + number(id) + "/edit", userPath + "/edit", sgPath + "/edit"} {
		page := request(t, admin, "GET", control+path, nil, 200)
		if !bytes.Contains(page.body, []byte(tag)) {
			t.Fatal("missing group or member", path)
		}
	}
	for _, path := range []string{"/api/user-groups", "/api/site-groups", "/api" + userPath, "/api" + sgPath} {
		request(t, guest, "GET", control+path, nil, 401)
		request(t, admin, "GET", control+path, nil, 200)
	}
	checkUpstream := func(page response) {
		t.Helper()
		if page.url.String() != target || string(page.body) != tag {
			t.Fatal("login did not reach upstream", page.url.Path)
		}
	}
	waitNodeStatus(t, member, target, 200)
	checkUpstream(submitLogin(t, member, request(t, member, "GET", target, nil, 200), control, tag, tag))
	for _, path := range []string{"/user-groups", "/site-groups", userPath + "/edit", sgPath + "/edit", "/api" + userPath, "/api" + sgPath} {
		request(t, member, "GET", control+path, nil, 403)
	}
	request(t, member, "DELETE", sgURL, nil, 403)
	request(t, member, "PUT", userGroupURL, map[string]any{"name": tag}, 403)
	request(t, admin, "POST", control+sgPath+"/delete", url.Values{}, 403)
	// Removing a redundant direct grant must not revoke access through a group.
	local["user_auth"] = true
	local["allowed_user_ids"] = []int64{uid}
	request(t, admin, "PUT", siteURL, local, 200)
	local["allowed_user_ids"] = []int64{}
	request(t, admin, "PUT", siteURL, local, 200)
	checkUpstream(request(t, member, "GET", target, nil, 200))
	editUsers := request(t, admin, "GET", control+userPath+"/edit", nil, 200)
	submitForm(t, admin, editUsers, control+userPath, url.Values{"name": {tag}})
	request(t, member, "GET", target, nil, 403)
	request(t, admin, "PUT", userGroupURL, map[string]any{"name": tag, "user_ids": []int64{uid}}, 200)
	checkUpstream(request(t, member, "GET", target, nil, 200))

	// Shared credentials can be copied only through the owning group's forms.
	edit := request(t, admin, "GET", control+sgPath+"/edit", nil, 200)
	secret := "secret-" + tag
	edit = submitForm(t, admin, edit, control+sgPath+"/passwords", url.Values{"name": {"shared"}, "password": {secret}})
	action := sitePasswordAction(t, sgPath, edit)
	copyCredential(t, admin, control+action+"/reveal", formValue(t, edit, "csrf_token"), "", 200, secret)
	profilePage := request(t, member, "GET", control+"/profile", nil, 200)
	copyCredential(t, member, control+action+"/reveal", formValue(t, profilePage, "csrf_token"), "", 403, secret)
	gate := request(t, guest, "GET", target, nil, 200)
	checkUpstream(request(t, guest, "POST", origin+"/_gateway/login", url.Values{
		"return": {gate.url.Query().Get("return")}, "csrf_token": {formValue(t, gate, "csrf_token")}, "password": {secret},
	}, 200))
	// A public overlay makes both methods inactive. Restoring private access
	// requires reauthentication, while the saved group and password remain.
	submitForm(t, admin, edit, control+sgPath, url.Values{"name": {tag}, "site_ids": {number(id)}, "visibility": {"public"}})
	checkUpstream(request(t, browser(t), "GET", target, nil, 200))
	edit = request(t, admin, "GET", control+sgPath+"/edit", nil, 200)
	submitForm(t, admin, edit, control+sgPath, url.Values{
		"name": {tag}, "site_ids": {number(id)}, "visibility": {"private"}, "policy": {"allowlist"},
		"user_auth": {"on"}, "password_auth": {"on"}, "allowed_user_group_ids": {number(groupID)}, "allowed_user_groups_present": {"1"},
	})
	assertSiteGate(t, request(t, guest, "GET", target, nil, 200), origin)
	var restored store.SiteGroup
	if err := json.Unmarshal(request(t, admin, "GET", sgURL, nil, 200).body, &restored); err != nil || restored.ActivePasswordCount != 1 || !slices.Equal(restored.AllowedUserGroupIDs, []int64{groupID}) {
		t.Fatal("group form lost credentials", err)
	}
	request(t, admin, "DELETE", sgURL, nil, 204)
	deleted = true
	request(t, admin, "GET", sgURL, nil, 404)
	// Historical lookup must not rely on today's membership or password owner.
	history := control + "/audit?" + url.Values{"kind": {"site_password"}, "site": {domain}, "result": {"success"}}.Encode()
	page := request(t, admin, "GET", history, nil, 200)
	copyCredential(t, admin, history, formValue(t, page, "csrf_token"), formValue(t, page, "audit_id"), 200, secret)
}
