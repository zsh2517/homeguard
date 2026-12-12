package integration

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSiteAccountProbeAndExpiredPassword(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	control, port := startServer(t, exe, false)
	admin, guest, denied := browser(t), browser(t), browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	origin := fmt.Sprintf("http://photos-%s.test:%d", tag, port)
	alias := fmt.Sprintf("http://album-%s.test:%d", tag, port)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.URL.RequestURI()) }))
	defer up.Close()
	payload := map[string]any{"name": tag, "public_url": origin, "aliases": []string{alias}, "upstream_url": up.URL, "policy": "allowlist", "user_auth": true, "password_auth": true, "enabled": true}
	var s site
	if json.Unmarshal(request(t, admin, "POST", control+"/api/sites", payload, 201).body, &s) != nil || s.ID == 0 {
		t.Fatal("failed to create mixed-access site")
	}
	sitePath := fmt.Sprintf("/sites/%d", s.ID)
	t.Cleanup(func() { request(t, admin, "DELETE", control+"/api"+sitePath, nil, 204) })
	var me account
	if json.Unmarshal(request(t, admin, "GET", control+"/api/me", nil, 200).body, &me) != nil || me.ID == 0 {
		t.Fatal("missing administrator")
	}
	// The administrator has a valid control session but initially no grant for this site.
	probe := func(client *http.Client, origin, fetchSite, want string, retry bool) {
		t.Helper()
		r, err := http.NewRequest("GET", fmt.Sprintf("%s/oidc/account-status?site_id=%d", control, s.ID), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", fetchSite)
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if want == "forbidden" {
			if res.StatusCode != 403 || res.Header.Get("Access-Control-Allow-Origin") != "" {
				t.Fatal("unregistered origin could read account status")
			}
			return
		}
		var status struct {
			Status string
			Retry  bool `json:"top_level_retry"`
		}
		if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&status) != nil || status.Status != want || (want == "anonymous" && status.Retry != retry) {
			t.Fatalf("probe status %d, %v, expected %s retry %t", res.StatusCode, status, want, retry)
		}
		if res.Header.Get("Access-Control-Allow-Origin") != origin || res.Header.Get("Access-Control-Allow-Credentials") != "true" || !strings.Contains(res.Header.Get("Cache-Control"), "no-store") {
			t.Fatal("incorrect credentialed CORS response")
		}
	}
	probe(guest, alias, "same-site", "anonymous", false)
	probe(guest, alias, "cross-site", "anonymous", true)
	probe(admin, alias, "same-site", "denied", false)
	probe(admin, "http://unlisted.test", "cross-site", "forbidden", false)
	target := alias + "/photos?item=7&sort=recent"
	var switchPage response
	for i, client := range []*http.Client{guest, admin} {
		first := request(t, client, "GET", target, nil, 200)
		status := 200
		if i == 1 {
			status = 403
		}
		returned := visitAccountWithStatus(t, client, first, true, status)
		if returned.url.Path != "/_gateway/login" || returned.url.Host != first.url.Host || returned.url.Query().Get("checked") != "1" || !strings.Contains(string(returned.body), `action="/_gateway/login"`) {
			t.Fatal("silent OIDC without permission must return once to the local password form")
		}
		if client == admin {
			link := regexp.MustCompile(`href="([^"]+)">切换账户登录`).FindSubmatch(returned.body)
			if link == nil {
				t.Fatal("no account switch offered to a signed-in but unauthorized visitor")
			}
			switchPage = request(t, client, "GET", alias+html.UnescapeString(string(link[1])), nil, 200)
			assertLoginPage(t, switchPage, control)
			if switchPage.url.Query().Get("reauth") != "1" {
				t.Fatal("account switch must prompt even with an existing session")
			}
		}
	}
	payload["allowed_user_ids"] = []int64{me.ID}
	request(t, admin, "PUT", control+"/api"+sitePath, payload, 200)
	probe(admin, alias, "cross-site", "available", false)
	resumed := submitForm(t, admin, switchPage, control+"/login", url.Values{
		"username": {"admin"}, "password": {os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")},
		"continue": {switchPage.url.Query().Get("continue")},
	})
	if resumed.url.String() != target {
		t.Fatal("explicit sign-in lost the original alias or query parameters")
	}
	// Resume the independent-password test with a clean site session.
	admin = browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	password := "local-" + tag
	edit := request(t, admin, "GET", control+sitePath+"/edit", nil, 200)
	edit = submitForm(t, admin, edit, control+sitePath+"/passwords", url.Values{"name": {"fixture"}, "password": {password}})
	pwAction := sitePasswordAction(t, sitePath, edit)
	for _, client := range []*http.Client{admin, denied} {
		gate := request(t, client, "GET", target, nil, 200)
		request(t, client, "POST", alias+"/_gateway/login", url.Values{"return": {gate.url.Query().Get("return")}, "csrf_token": {formValue(t, gate, "csrf_token")}, "password": {password}}, 200)
	}
	submitForm(t, admin, edit, control+pwAction, url.Values{"name": {"fixture"}, "enabled": {"on"}, "expires_at": {"2000-01-01T00:00"}})
	expired := request(t, admin, "GET", target, nil, 403)
	assertSiteGate(t, expired, alias)
	landed := visitAccount(t, admin, expired, true)
	if landed.url.String() != target || string(landed.body) != "/photos?item=7&sort=recent" {
		t.Fatal("authorized account did not take over an expired independent credential")
	}
	expired = request(t, denied, "GET", target, nil, 403)
	assertSiteGate(t, expired, alias)
	q := expired.url.Query()
	q.Set("prompt", "none")
	returned := request(t, denied, "GET", alias+"/_gateway/login/account?"+q.Encode(), nil, 403)
	if returned.url.Query().Get("checked") != "1" || !strings.Contains(string(returned.body), "过期") || !strings.Contains(string(returned.body), `action="/_gateway/login"`) {
		t.Fatal("expired credential notice did not survive the silent round trip")
	}
}
