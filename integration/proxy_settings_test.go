package integration

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

type forwardingHeaders struct{ transport http.RoundTripper }

func (rt forwardingHeaders) RoundTrip(r *http.Request) (*http.Response, error) {
	copy := r.Clone(r.Context())
	copy.Header.Set("X-Forwarded-For", "192.0.2.200, 198.51.100.42, 10.8.0.2")
	copy.Header.Set("Forwarded", "for=192.0.2.200")
	copy.Header.Set("X-Forwarded-Host", "untrusted.test")
	copy.Header.Set("X-Forwarded-Proto", "https")
	copy.Header.Set("CF-Ray", "test-ray-id")
	copy.Header.Set("X-Application-Marker", "pass-through")
	for _, key := range []string{"X-Real-IP", "CF-Connecting-IP", "CF-Connecting-IPv6", "CF-Pseudo-IPv4", "True-Client-IP"} {
		copy.Header.Set(key, "192.0.2.200")
	}
	return rt.transport.RoundTrip(copy)
}

func TestProxySettingsAuditAndUpstream(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires an isolated CI database to change system settings")
	}
	binary, err := filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	control, port := startServer(t, binary, false)
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	client := browser(t)
	client.Transport = forwardingHeaders{client.Transport}
	login := map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}
	request(t, client, "POST", control+"/api/login", login, 200)
	configure := func(mode, ranges string) {
		page := request(t, client, "GET", control+"/system/proxy", nil, 200)
		submitForm(t, client, page, control+"/system/proxy", url.Values{"mode": {mode}, "trusted_proxies": {ranges}})
	}
	t.Cleanup(func() { configure("direct", "") })
	configure("xff", "127.0.0.1/32\n10.8.0.0/16")
	request(t, client, "POST", control+"/api/login", login, 200)
	var lastLogin string
	if err := db.QueryRow("SELECT host(source_ip) FROM audit_events WHERE kind='account_login' AND username='admin' ORDER BY id DESC LIMIT 1").Scan(&lastLogin); err != nil || lastLogin != "198.51.100.42" {
		t.Fatalf("login audit IP %q, %v", lastLogin, err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, k := range []string{"Forwarded", "X-Real-IP", "CF-Connecting-IP", "CF-Connecting-IPv6", "CF-Pseudo-IPv4", "True-Client-IP"} {
			if r.Header.Get(k) != "" {
				t.Errorf("unexpected forwarding header %s", k)
			}
		}
		if r.Header.Get("CF-Ray") != "test-ray-id" || r.Header.Get("X-Application-Marker") != "pass-through" {
			t.Error("origin lost a non-address request header")
		}
		if r.Header.Get("X-Forwarded-Host") == "untrusted.test" || r.Header.Get("X-Forwarded-Proto") != "http" {
			t.Error("origin received an untrusted forwarding host or scheme")
		}
		fmt.Fprint(w, r.Header.Get("X-Forwarded-For"))
	}))
	defer upstream.Close()
	domain := "proxy-audit-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ".test"
	origin := fmt.Sprintf("http://%s:%d", domain, port)
	created := request(t, client, "POST", control+"/api/sites", map[string]any{
		"name": domain, "upstream_url": upstream.URL, "public_url": origin, "policy": "public", "enabled": true, "access_log_mode": "detailed",
	}, 201)
	var s site
	if err := json.Unmarshal(created.body, &s); err != nil || s.ID == 0 {
		t.Fatal("failed to create proxy test site")
	}
	t.Cleanup(func() { request(t, client, "DELETE", fmt.Sprintf("%s/api/sites/%d", control, s.ID), nil, 204) })
	if got := string(request(t, client, "GET", origin+"/report", nil, 200).body); got != "198.51.100.42" {
		t.Fatalf("unexpected origin IP: %s", got)
	}
	for _, kind := range []string{"management", "site_access"} {
		var ip string
		if err := db.QueryRow("SELECT host(source_ip) FROM audit_events WHERE kind=$1 AND site_id=$2 ORDER BY id DESC LIMIT 1", kind, s.ID).Scan(&ip); err != nil || ip != "198.51.100.42" {
			t.Fatalf("%s source address = %q, %v", kind, ip, err)
		}
	}
	configure("direct", "")
	if got := string(request(t, client, "GET", origin+"/report", nil, 200).body); got != "127.0.0.1" {
		t.Fatalf("untrusted origin IP: %s", got)
	}
}
