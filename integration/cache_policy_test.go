package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSiteCachePolicy(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	control, port := startServer(t, exe, true)
	const upstreamPolicy = "private, no-cache"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", upstreamPolicy)
		w.Header().Set("Content-Type", "image/webp")
		w.Write([]byte("preview"))
	}))
	t.Cleanup(upstream.Close)
	admin, visitor := browser(t), browser(t)
	visitor.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request(t, admin, "POST", control+"/api/login", map[string]string{
		"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD"),
	}, 200)
	tag := "cache-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	origin := fmt.Sprintf("http://%s.test:%d", tag, port)
	alias := fmt.Sprintf("http://alias-%s.test:%d", tag, port)
	in := map[string]any{"name": tag, "public_url": origin, "aliases": []string{alias}, "upstream_url": upstream.URL,
		"policy": "authenticated", "user_auth": true, "enabled": true, "path_allowlist": "^/assets/", "node_ids": []int64{1}}
	var saved struct{ ID int64 }
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", in, 201).body, &saved); err != nil || saved.ID == 0 {
		t.Fatal("create site", err)
	}
	path := fmt.Sprintf("/sites/%d", saved.ID)
	api := control + "/api" + path
	t.Cleanup(func() { request(t, admin, "DELETE", api, nil, 204) })
	check := func(target, want string) {
		t.Helper()
		res, err := visitor.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if got := res.Header.Values("Cache-Control"); res.StatusCode != 200 || !slices.Equal(got, []string{want}) {
			t.Fatalf("%s: got %d %q, want 200 %q", target, res.StatusCode, got, want)
		}
	}
	waitNodeStatus(t, visitor, origin+"/assets/preview", 200)
	check(origin+"/assets/preview", "private, no-store")
	in["cache_policy"] = map[string]any{"mode": "media", "rules": []map[string]any{
		{"pattern": "^/assets/preview$", "mode": "follow"},
		{"pattern": "^/restricted/", "mode": "force"},
	}}
	request(t, admin, "PUT", api, in, 200)
	check(origin+"/assets/other", "private, max-age=86400")
	check(alias+"/assets/preview?v=2", upstreamPolicy)
	request(t, visitor, "GET", origin+"/restricted/image", nil, 303)
	in["cache_policy"] = map[string]any{"mode": "follow", "rules": []map[string]any{{"pattern": "[", "mode": "force"}}}
	request(t, admin, "PUT", api, in, 400)
	delete(in, "cache_policy")
	request(t, admin, "PUT", api, in, 200)
	check(origin+"/assets/other", "private, max-age=86400")
	editor := request(t, admin, "GET", control+path+"/edit", nil, 200)
	if !strings.Contains(string(editor.body), "^/assets/preview$") {
		t.Fatal("missing saved cache policy in editor")
	}
	form := url.Values{"name": {tag}, "public_url": {origin}, "upstream_url": {upstream.URL}, "enabled": {"on"},
		"visibility": {"private"}, "policy": {"authenticated"}, "user_auth": {"on"}, "node_ids": {"1"}, "path_allowlist": {"^/assets/"},
		"cache_mode": {"follow"}, "cache_rule_pattern": {"^/assets/preview$", "^/assets/"},
		"cache_rule_mode": {"custom", "no_store"}, "cache_rule_max_age": {"60", ""}, "cache_rule_must_revalidate": {"1"}}
	submitForm(t, admin, editor, control+path, form)
	check(origin+"/assets/preview", "private, max-age=60, must-revalidate")
	check(origin+"/assets/other", "private, no-store")
}
