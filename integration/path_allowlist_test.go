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
)

func TestSitePathAllowlist(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	control, port := startServer(t, exe, true)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s", r.Method, r.URL.RequestURI())
	}))
	t.Cleanup(upstream.Close)
	admin, guest := browser(t), browser(t)
	guest.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request(t, admin, "POST", control+"/api/login", map[string]string{
		"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD"),
	}, 200)
	tag := "paths-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	origin := fmt.Sprintf("http://%s.test:%d", tag, port)
	alias := fmt.Sprintf("http://alias-%s.test:%d", tag, port)
	const rules = "^/api/member/pricing$\n^/hooks/[0-9]+$"
	in := map[string]any{"name": tag, "public_url": origin, "aliases": []string{alias}, "upstream_url": upstream.URL,
		"policy": "authenticated", "user_auth": true, "enabled": true, "path_allowlist": rules, "node_ids": []int64{1}}
	var saved struct {
		ID    int64  `json:"id"`
		Rules string `json:"path_allowlist"`
	}
	res := request(t, admin, "POST", control+"/api/sites", in, 201)
	if err := json.Unmarshal(res.body, &saved); err != nil || saved.ID == 0 || saved.Rules != rules {
		t.Fatal("create lost path allowlist", err)
	}
	path := fmt.Sprintf("/sites/%d", saved.ID)
	api := control + "/api" + path
	t.Cleanup(func() { request(t, admin, "DELETE", api, nil, 204) })
	const pricing = "/api/member/pricing"
	waitNodeStatus(t, guest, origin+pricing, 200)
	if got := request(t, guest, "GET", alias+pricing+"?cycle=monthly", nil, 200); string(got.body) != "GET "+pricing+"?cycle=monthly" {
		t.Fatal("proxy changed the request or did not reach the upstream")
	}
	request(t, guest, "POST", origin+"/hooks/123", nil, 200)
	request(t, guest, "GET", origin+pricing+"/other", nil, 303)
	request(t, guest, "GET", origin+"/private?next="+pricing, nil, 303)
	request(t, guest, "POST", origin+"/private", nil, 401)

	in["path_allowlist"] = "^/private$\n["
	bad := request(t, admin, "PUT", api, in, 400)
	if !strings.Contains(string(bad.body), "第 2 行") {
		t.Fatal("invalid pattern should identify the bad line")
	}
	delete(in, "path_allowlist")
	saved.Rules = ""
	if err := json.Unmarshal(request(t, admin, "PUT", api, in, 200).body, &saved); err != nil || saved.Rules != rules {
		t.Fatal("invalid pattern or legacy update changed the rules", err)
	}
	editor := request(t, admin, "GET", control+path+"/edit", nil, 200)
	if !strings.Contains(string(editor.body), `name="path_allowlist"`) || !strings.Contains(string(editor.body), rules) {
		t.Fatal("editor did not restore rules")
	}
	form := url.Values{"name": {tag}, "public_url": {origin}, "upstream_url": {upstream.URL}, "enabled": {"on"},
		"visibility": {"private"}, "policy": {"authenticated"}, "user_auth": {"on"}, "node_ids": {"1"},
		"path_allowlist": {"^/webhook$\r\n\r\n^/assets/"}}
	submitForm(t, admin, editor, control+path, form)
	waitNodeStatus(t, guest, origin+pricing, 303)
	request(t, guest, "GET", origin+"/assets/file.css", nil, 200)
	request(t, guest, "POST", origin+"/webhook", nil, 200)
	in["path_allowlist"] = ""
	request(t, admin, "PUT", api, in, 200)
	waitNodeStatus(t, guest, origin+"/webhook", 303)
	request(t, guest, "GET", origin+"/assets/file.css", nil, 303)
}
