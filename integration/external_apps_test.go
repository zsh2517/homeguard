package integration

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestExternalAppPortal(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires isolated integration environment")
	}
	origin, _ := startServer(t, exe, false)
	admin, member := browser(t), browser(t)
	request(t, admin, "POST", origin+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "portal-" + tag
	pass := "fixture-" + tag
	created := request(t, admin, "POST", origin+"/api/users", map[string]any{"username": name, "password": pass, "role": "user", "enabled": true}, 201)
	var user struct{ ID int64 }
	if err := json.Unmarshal(created.body, &user); err != nil || user.ID == 0 {
		t.Fatal("could not create portal fixture")
	}
	id := strconv.FormatInt(user.ID, 10)
	t.Cleanup(func() { request(t, admin, "DELETE", origin+"/api/users/"+id, nil, 204) })
	request(t, member, "POST", origin+"/api/login", map[string]string{"username": name, "password": pass}, 200)
	formPage := request(t, admin, "GET", origin+"/apps/new", nil, 200)
	form := url.Values{"name": {name}, "csrf_token": {formValue(t, formPage, "csrf_token")}, "access": {"selected"}, "client_type": {"public"}, "consent_policy": {"first"}, "subject_source": {"app"}, "enabled": {"on"},
		"redirect_uris": {"https://rp.example/callback"}, "initiate_login_uri": {"https://rp.example/start?tenant=one"}}
	page := request(t, admin, "POST", origin+"/apps/new", form, 200)
	if !strings.HasPrefix(page.url.Path, "/apps/ext_") {
		t.Fatal("app missing after create")
	}
	appURL := origin + page.url.Path
	t.Cleanup(func() {
		request(t, admin, "POST", appURL+"/delete", url.Values{"csrf_token": {form.Get("csrf_token")}}, 200)
	})
	portal := func(visible bool) {
		t.Helper()
		result := request(t, member, "GET", origin+"/apps", nil, 200)
		if strings.Contains(string(result.body), "<h2>"+name+"</h2>") != visible || strings.Contains(string(result.body), "/apps/new") {
			t.Fatalf("wrong visibility or management entry in member's portal, expected visible=%t", visible)
		}
	}
	portal(false)
	request(t, member, "GET", appURL, nil, 403)
	request(t, member, "GET", appURL+"/launch", nil, 404)
	form.Set("allowed_user", id)
	request(t, admin, "POST", appURL, form, 200)
	portal(true)
	form.Set("access", "all")
	form.Del("allowed_user")
	hidden := request(t, admin, "POST", appURL, form, 200)
	if !strings.Contains(string(hidden.body), `name="allowed_user" value="`+id+`" checked`) {
		t.Fatal("inactive app grant was not retained for editing")
	}
	form.Set("access", "selected")
	form.Set("allowed_user", id)
	request(t, admin, "POST", appURL, form, 200)
	portal(true)
	member.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := member.Get(appURL + "/launch?iss=ignored")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	target, err := res.Location()
	if res.StatusCode != 303 || err != nil || target.Scheme != "https" || target.Host != "rp.example" || target.Path != "/start" || target.Query().Get("tenant") != "one" || target.Query().Get("iss") != origin {
		t.Fatal("login initiation did not redirect to registered RP with the configured issuer")
	}
	form.Set("initiate_login_uri", "")
	request(t, admin, "POST", appURL, form, 200)
	request(t, member, "GET", appURL+"/launch", nil, 404)
	result := request(t, member, "GET", origin+"/apps", nil, 200)
	if !strings.Contains(string(result.body), "请从应用发起登录") {
		t.Fatal("missing RP initiated login guidance")
	}
	form.Del("enabled")
	request(t, admin, "POST", appURL, form, 200)
	portal(false)
}
