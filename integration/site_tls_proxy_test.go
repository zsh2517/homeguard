package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestSiteLoginBehindTLSProxy(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("requires the PostgreSQL integration environment")
	}
	control, gatewayPort := startServer(t, exe, false)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.RequestURI())
	}))
	t.Cleanup(upstream.Close)
	// Match Caddy's TLS termination: preserve the incoming Host and forward
	// requests over HTTP, including the original scheme in X-Forwarded-Proto.
	gateway := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", gatewayPort)}
	front := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(gateway)
		p.Out.Host = p.In.Host
		p.SetXForwarded()
	}})
	t.Cleanup(front.Close)
	admin := browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)

	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme+"_registered", func(t *testing.T) {
			origin := scheme + strings.TrimPrefix(front.URL, "https")
			settings := map[string]any{"name": "TLS proxy", "public_url": origin, "upstream_url": upstream.URL,
				"policy": "authenticated", "enabled": true, "user_auth": true, "password_auth": true}
			var s site
			if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", settings, 201).body, &s); err != nil || s.ID == 0 {
				t.Fatal("failed to register proxied site")
			}
			sitePath := fmt.Sprintf("/sites/%d", s.ID)
			t.Cleanup(func() { request(t, admin, "DELETE", control+"/api"+sitePath, nil, 204) })
			const pwd = "proxied-password-fixture"
			edit := request(t, admin, "GET", control+sitePath+"/edit", nil, 200)
			submitForm(t, admin, edit, control+sitePath+"/passwords", url.Values{"name": {"TLS test"}, "password": {pwd}})

			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: front.Client().Transport, Jar: jar, Timeout: admin.Timeout}
			const resource = "/private/item?view=full&tag=1"
			target := front.URL + resource
			page := request(t, client, "GET", target, nil, 200)
			assertSiteGate(t, page, front.URL)
			form := url.Values{"return": {page.url.Query().Get("return")}, "csrf_token": {formValue(t, page, "csrf_token")}, "password": {pwd}}
			post, err := http.NewRequest(http.MethodPost, front.URL+"/_gateway/login", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			post.Header.Set("Origin", "null")
			post.Header.Set("Sec-Fetch-Site", "same-origin")
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			res, err := client.Do(post)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			dest, err := res.Location()
			if err != nil || res.StatusCode != http.StatusSeeOther || dest.String() != target {
				t.Fatalf("password POST returned %d, Location %q", res.StatusCode, res.Header.Get("Location"))
			}
			if scheme == "https" {
				var secured bool
				for _, cookie := range res.Cookies() {
					if cookie.Name == "hg_session" && cookie.HttpOnly && cookie.Secure {
						secured = true
					}
				}
				if !secured {
					t.Fatal("HTTPS site session cookie missing HttpOnly or Secure")
				}
			}
			if got := request(t, client, "GET", dest.String(), nil, 200); string(got.body) != resource {
				t.Fatal("password session did not reach the requested upstream resource")
			}
			if scheme == "https" {
				// Start with a fresh browser and run the complete OIDC flow. A
				// callback using the gateway's HTTP backend could not reach this TLS listener.
				member := browser(t)
				member.Transport = front.Client().Transport
				entry := request(t, member, "GET", target, nil, 200)
				got := submitLogin(t, member, entry, control, "admin", os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD"))
				if got.url.String() != target || string(got.body) != resource {
					t.Fatal("OIDC did not return to the registered HTTPS site and resource")
				}
			}
		})
	}
}
