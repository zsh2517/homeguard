package integration

import (
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSystemMiscErrorSiteName(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires an isolated gateway database to change global error-page settings")
	}
	control, port := startServer(t, exe, false)
	admin, member := browser(t), browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	settings := control + "/system/misc"
	if landing := request(t, admin, "GET", control+"/system", nil, 200); !strings.Contains(string(landing.body), `href="/system/misc"`) {
		t.Fatal("system navigation is missing the miscellaneous settings tab")
	}
	page := request(t, admin, "GET", settings, nil, 200)
	checkbox := regexp.MustCompile(`<input\b[^>]*\bname="show_site_name_on_error"[^>]*>`)
	checkSetting := func(page response, enabled bool) {
		t.Helper()
		input := checkbox.FindString(string(page.body))
		if input == "" || strings.Contains(input, "checked") != enabled {
			t.Fatalf("expected miscellaneous checkbox checked=%t", enabled)
		}
	}
	checkSetting(page, false)
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	user := account{Username: "misc-" + tag, Password: "fixture-" + tag, Role: "user", Enabled: true}
	var created account
	if json.Unmarshal(request(t, admin, "POST", control+"/api/users", user, 201).body, &created) != nil || created.ID == 0 {
		t.Fatal("failed to create an ordinary account")
	}
	t.Cleanup(func() { request(t, admin, "DELETE", fmt.Sprintf("%s/api/users/%d", control, created.ID), nil, 204) })
	request(t, member, "POST", control+"/api/login", map[string]string{"username": user.Username, "password": user.Password}, 200)
	request(t, member, "GET", settings, nil, 403)
	enable := url.Values{"show_site_name_on_error": {"on"}}
	request(t, admin, "POST", settings, enable, 403)
	profile := request(t, member, "GET", control+"/profile", nil, 200)
	request(t, member, "POST", settings, url.Values{"show_site_name_on_error": {"on"}, "csrf_token": {formValue(t, profile, "csrf_token")}}, 403)

	// Use a display name distinct from the host so URL links cannot satisfy a title assertion.
	name := "Private httpbin (request Host)"
	origin := fmt.Sprintf("http://misc-%s.test:%d", tag, port)
	var siteRow site
	input := map[string]any{"name": name, "public_url": origin, "upstream_url": control, "policy": "allowlist", "user_auth": true, "password_auth": true, "enabled": true}
	if json.Unmarshal(request(t, admin, "POST", control+"/api/sites", input, 201).body, &siteRow) != nil || siteRow.ID == 0 {
		t.Fatal("failed to create the test site")
	}
	t.Cleanup(func() { request(t, admin, "DELETE", fmt.Sprintf("%s/api/sites/%d", control, siteRow.ID), nil, 204) })
	heading := regexp.MustCompile(`<h1\b[^>]*>[^<]*` + regexp.QuoteMeta(name))
	probeDeniedURL := regexp.MustCompile(`data-denied="([^"]+)"`)
	checkError := func(page response, message string, enabled bool) {
		t.Helper()
		body := string(page.body)
		if !strings.Contains(body, message) || heading.MatchString(body) != enabled || (!enabled && strings.Contains(body, name)) {
			t.Fatalf("%s: incorrect error message or site-name visibility (enabled=%t)", page.url.Path, enabled)
		}
	}
	verify := func(enabled bool) {
		t.Helper()
		first := request(t, member, "GET", origin+"/", nil, 200)
		if !heading.Match(first.body) {
			t.Fatal("normal login page lost its site name")
		}
		match := probeDeniedURL.FindSubmatch(first.body)
		if match == nil {
			t.Fatal("missing destination for a denied account probe")
		}
		probeDenied := request(t, member, "GET", origin+html.UnescapeString(string(match[1])), nil, 403)
		checkError(probeDenied, "当前账户没有访问此站点的权限", enabled)
		if strings.Contains(string(probeDenied.body), "data-probe=") {
			t.Fatal("the denied page restarted the account probe")
		}
		denied := visitAccountWithStatus(t, member, first, true, 403)
		checkError(denied, "当前账户没有访问此站点的权限", enabled)
		wrong := request(t, member, "POST", origin+"/_gateway/login", url.Values{
			"return": {"/"}, "password": {"wrong-fixture"}, "csrf_token": {formValue(t, first, "csrf_token")},
		}, 401)
		checkError(wrong, "独立密码错误", enabled)
		unknown := request(t, member, "GET", fmt.Sprintf("http://unconfigured-%s.test:%d/", tag, port), nil, 404)
		checkError(unknown, "站点不存在", false)
	}
	verify(false)
	t.Cleanup(func() { submitForm(t, admin, page, settings, url.Values{}) })
	checkSetting(submitForm(t, admin, page, settings, enable), true)
	verify(true)
	checkSetting(submitForm(t, admin, page, settings, url.Values{}), false)
	verify(false)
	history := request(t, admin, "GET", control+"/audit?kind=management&operation=system.misc&result=success", nil, 200)
	for _, saved := range []string{"show_site_name_on_error=true", "show_site_name_on_error=false"} {
		if !strings.Contains(string(history.body), saved) {
			t.Fatalf("missing management audit for %s", saved)
		}
	}
}
