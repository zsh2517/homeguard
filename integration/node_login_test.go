package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/store"
)

func TestSeparateGatewayLoginAndRevocation(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires the isolated node integration environment")
	}
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	token := "integration-self-" + tag
	control := startNodeTestControl(t, exe, token)
	port := startNodeTestGateway(t, exe, control, token)
	origin := fmt.Sprintf("http://node-auth-%s.test:%d", tag, port)
	target := origin + "/private/doc?format=text"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%s|%s", r.Header.Get("X-HOMEGUARD-UID"), r.Header.Get("X-HOMEGUARD-PASSWORD"), r.URL.RequestURI())
	}))
	t.Cleanup(up.Close)
	admin, member, guest := browser(t), browser(t), browser(t)
	pass := os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": pass}, 200)
	var owner account
	if err := json.Unmarshal(request(t, admin, "GET", control+"/api/me", nil, 200).body, &owner); err != nil || owner.ID == 0 {
		t.Fatal("missing administrator")
	}
	headers := store.DefaultIdentityHeaders()
	headers.Enabled = true
	headers.UID.Enabled = true
	headers.Password.Enabled = true
	settings := map[string]any{"name": tag, "public_url": origin, "upstream_url": up.URL, "policy": "allowlist", "enabled": true,
		"allowed_user_ids": []int64{owner.ID}, "user_auth": true, "password_auth": true, "identity_headers": headers}
	var app site
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", settings, 201).body, &app); err != nil || app.ID == 0 {
		t.Fatal("missing private site")
	}
	editorPath := fmt.Sprintf("/sites/%d", app.ID)
	endpoint := control + "/api" + editorPath
	t.Cleanup(func() { request(t, admin, "DELETE", endpoint, nil, 204) })
	waitNodeStatus(t, guest, target, 200)
	landing := submitLogin(t, member, request(t, member, "GET", target, nil, 200), control, "admin", pass)
	check := func(page response, uid, secret string) {
		t.Helper()
		if page.url.String() != target || string(page.body) != uid+"|"+secret+"|/private/doc?format=text" {
			t.Fatalf("upstream received incorrect node admission for %s", uid)
		}
	}
	uid := strconv.FormatInt(owner.ID, 10)
	check(landing, uid, "")
	check(request(t, member, "GET", target, nil, 200), uid, "")

	secret := "node-password-" + tag
	editor := request(t, admin, "GET", control+editorPath+"/edit", nil, 200)
	editor = submitForm(t, admin, editor, control+editorPath+"/passwords", url.Values{"name": {"node fixture"}, "password": {secret}})
	passwordAction := sitePasswordAction(t, editorPath, editor)
	gate := request(t, guest, "GET", target, nil, 200)
	passForm := url.Values{"return": {gate.url.Query().Get("return")}, "csrf_token": {formValue(t, gate, "csrf_token")}, "password": {secret}}
	check(request(t, guest, "POST", origin+"/_gateway/login", passForm, 200), "-1", secret)
	check(request(t, guest, "GET", target, nil, 200), "-1", secret)
	settings["allowed_user_ids"] = []int64{}
	request(t, admin, "PUT", endpoint, settings, 200)
	denied := request(t, member, "GET", target, nil, 403)
	if !strings.Contains(string(denied.body), "当前账户没有访问") {
		t.Fatal("site user revocation did not reach separate gateway")
	}
	check(request(t, guest, "GET", target, nil, 200), "-1", secret)
	submitForm(t, admin, editor, control+passwordAction, url.Values{"name": {"node fixture"}})
	denied = request(t, guest, "GET", target, nil, 403)
	if !strings.Contains(string(denied.body), "独立密码已停用") {
		t.Fatal("disabled password remained active on separate gateway")
	}
}
