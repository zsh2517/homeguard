// Package integration tests the compiled gateway against a migrated PostgreSQL database.
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type account struct {
	ID       int64  `json:"id,omitempty"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	Role     string `json:"role"`
	Enabled  bool   `json:"enabled"`
}

type site struct {
	ID          int64    `json:"id,omitempty"`
	Name        string   `json:"name"`
	PublicURL   string   `json:"public_url"`
	Aliases     []string `json:"aliases,omitempty"`
	UpstreamURL string   `json:"upstream_url"`
	Policy      string   `json:"policy"`
	Enabled     bool     `json:"enabled"`
	Allowed     []int64  `json:"allowed_user_ids"`
}

type response struct {
	url  *url.URL
	body []byte
}

func request(t *testing.T, c *http.Client, method, target string, input any, want int) response {
	t.Helper()
	var body io.Reader
	contentType := "application/json"
	if form, ok := input.(url.Values); ok {
		body = strings.NewReader(form.Encode())
		contentType = "application/x-www-form-urlencoded"
	} else if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	if input != nil {
		r.Header.Set("Content-Type", contentType)
	}
	r.Header.Set("Accept", "text/html,application/json")
	resp, err := c.Do(r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, r.URL.Path, err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s: got HTTP %d at %s, want %d", method, r.URL.Path, resp.StatusCode, resp.Request.URL.Path, want)
	}
	return response{resp.Request.URL, payload}
}

func browser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Route only the in-process test hostnames. Keep URLs, Host, redirects
	// and cookie scoping identical to an actual browser on a homelab LAN.
	tr := &http.Transport{DialContext: func(ctx context.Context, n, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if host != "localhost" && host != "127.0.0.1" && !strings.HasSuffix(host, ".test") {
			return nil, fmt.Errorf("unexpected hostname %s", host)
		}
		return (&net.Dialer{}).DialContext(ctx, n, net.JoinHostPort("127.0.0.1", port))
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Jar: jar, Transport: tr, Timeout: 12 * time.Second}
}

func availablePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startServer(t *testing.T, binary string, shared bool, extraConfig ...string) (controlURL string, dataPort int) {
	t.Helper()
	controlPort := availablePort(t)
	dataPort = controlPort
	if !shared {
		for dataPort == controlPort {
			dataPort = availablePort(t)
		}
	}
	controlURL = fmt.Sprintf("http://localhost:%d", controlPort)
	config := fmt.Sprintf("[control]\nlisten = \"127.0.0.1:%d\"\npublic_url = %q\nself_token = \"integration-self\"\n[gateway]\nlisten = \"127.0.0.1:%d\"\ncontrol_url = \"http://127.0.0.1:%d\"\ncontrol_token = \"integration-self\"\n", controlPort, controlURL, dataPort, controlPort)
	config += strings.Join(extraConfig, "\n")
	dir := t.TempDir()
	cfg := filepath.Join(dir, "homeguard.toml")
	if err := os.WriteFile(cfg, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binary, "serve")
	cmd.Env = append(os.Environ(), "GATEWAY_CONFIG="+cfg, "LISTEN_ADDR=")
	logFile, err := os.Create(filepath.Join(dir, "gateway.log"))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err = cmd.Start(); err != nil {
		cancel()
		logFile.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait(); _ = logFile.Close() })
	client := browser(t)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		res, err := client.Get(controlURL + "/healthz")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				waitNodeStatus(t, client, fmt.Sprintf("http://unassigned.test:%d/", dataPort), 404)
				return controlURL, dataPort
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	data, _ := os.ReadFile(logFile.Name())
	t.Fatalf("gateway readiness timed out: %s", data)
	return "", 0
}

func assertLoginPage(t *testing.T, res response, control string) {
	t.Helper()
	if "http://"+res.url.Host != control || res.url.Path != "/login" {
		t.Fatalf("expected control login page; got %s%s", res.url.Host, res.url.Path)
	}
	cont, err := url.Parse(res.url.Query().Get("continue"))
	if err != nil || cont.IsAbs() || cont.Host != "" || cont.Path != "/oidc/authorize" {
		t.Fatal("missing local OIDC authorization continuation")
	}
	if !bytes.Contains(res.body, []byte("csrf_token")) || !bytes.Contains(res.body, []byte("<form")) {
		t.Fatal("expected a server-rendered login form")
	}
}

func submitLogin(t *testing.T, client *http.Client, page response, control string, username, password string) response {
	t.Helper()
	page = visitAccount(t, client, page, false)
	assertLoginPage(t, page, control)
	form := url.Values{"username": {username}, "password": {password}, "continue": {page.url.Query().Get("continue")}}
	return submitForm(t, client, page, control+"/login", form)
}

func assertSiteGate(t *testing.T, page response, origin string) {
	t.Helper()
	if page.url.Scheme+"://"+page.url.Host != origin || page.url.Path != "/_gateway/login" || !bytes.Contains(page.body, []byte("/_gateway/login/account")) {
		t.Fatalf("expected account entry on the visited site, got %s%s", page.url.Host, page.url.Path)
	}
}

// Follow the data-plane account action as a browser would after a positive
// probe (silent) or an explicit click on the account sign-in link.
func visitAccount(t *testing.T, client *http.Client, page response, silent bool) response {
	t.Helper()
	return visitAccountWithStatus(t, client, page, silent, 200)
}

func visitAccountWithStatus(t *testing.T, client *http.Client, page response, silent bool, want int) response {
	t.Helper()
	q := page.url.Query()
	values := url.Values{"return": {q.Get("return")}}
	if silent {
		values.Set("prompt", "none")
	}
	if notice := q.Get("notice"); notice != "" {
		values.Set("notice", notice)
	}
	origin := page.url.Scheme + "://" + page.url.Host
	assertSiteGate(t, page, origin)
	return request(t, client, "GET", origin+"/_gateway/login/account?"+values.Encode(), nil, want)
}

func submitForm(t *testing.T, client *http.Client, page response, action string, form url.Values) response {
	t.Helper()
	for _, cookie := range client.Jar.Cookies(page.url) {
		if cookie.Name == "hg_console_csrf" && bytes.Contains(page.body, []byte(cookie.Value)) {
			form.Set("csrf_token", cookie.Value)
		}
	}
	if form.Get("csrf_token") == "" {
		t.Fatal("rendered form has no matching CSRF token")
	}
	return request(t, client, "POST", action, form, 200)
}

func TestGateway(t *testing.T) {
	keys := []string{"GATEWAY_TEST_BINARY", "GATEWAY_TEST_ADMIN_PASSWORD", "DATABASE_URL"}
	if os.Getenv(keys[0]) == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	for _, key := range keys {
		if os.Getenv(key) == "" {
			t.Fatalf("%s is required", key)
		}
	}
	binary, err := filepath.Abs(os.Getenv(keys[0]))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"shared", "split"} {
		t.Run(mode, func(t *testing.T) {
			shared := mode == "shared"
			control, dataPort := startServer(t, binary, shared)
			userAgent, adminAgent := browser(t), browser(t)
			// Both listener modes must return 404 for an unknown data-plane host.
			request(t, userAgent, "GET", fmt.Sprintf("http://unknown.test:%d/api/me", dataPort), nil, 404)
			wrongHost := "http://alternate.test:" + strings.Split(control, ":")[2]
			if shared {
				request(t, userAgent, "GET", wrongHost+"/api/me", nil, 404)
			} else {
				request(t, userAgent, "GET", wrongHost+"/api/me", nil, 401)
			}
			var metadata struct {
				Issuer string `json:"issuer"`
			}
			doc := request(t, userAgent, "GET", control+"/.well-known/openid-configuration", nil, 200)
			if json.Unmarshal(doc.body, &metadata) != nil || metadata.Issuer != control {
				t.Fatal("discovery issuer does not match control.public_url")
			}

			login := func(agent *http.Client, name, password string, want int) {
				t.Helper()
				request(t, agent, "POST", control+"/api/login", map[string]string{"username": name, "password": password}, want)
			}
			login(adminAgent, "admin", os.Getenv(keys[1]), 200)
			if os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") == "1" {
				// Enabled only by the disposable CI database, which bootstraps exactly one user.
				var owner account
				if json.Unmarshal(request(t, adminAgent, "GET", control+"/api/me", nil, 200).body, &owner) != nil || owner.ID < 1 {
					t.Fatal("missing bootstrapped administrator")
				}
				request(t, adminAgent, "DELETE", fmt.Sprintf("%s/api/users/%d", control, owner.ID), nil, 409)
				request(t, adminAgent, "GET", control+"/api/me", nil, 200)
			}
			tag := strconv.FormatInt(time.Now().UnixNano(), 36)
			password := "fixture-" + tag
			user := account{Username: "test-" + tag, Password: password, Role: "user", Enabled: true}
			created := request(t, adminAgent, "POST", control+"/api/users", user, 201)
			if json.Unmarshal(created.body, &user) != nil || user.ID < 1 {
				t.Fatal("invalid user creation response")
			}
			user.Password = ""
			userEndpoint := fmt.Sprintf("%s/api/users/%d", control, user.ID)
			userDeleted := false
			t.Cleanup(func() {
				if !userDeleted {
					request(t, adminAgent, "DELETE", userEndpoint, nil, 204)
				}
			})

			echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "%s %s", r.Method, r.URL.RequestURI()) }))
			defer echo.Close()
			siteURL := fmt.Sprintf("http://nas-%s.test:%d", tag, dataPort)
			aliasURL := fmt.Sprintf("http://nas-alt-%s.test:%d", tag, dataPort)
			v := site{Name: "integration-" + tag, PublicURL: siteURL, Aliases: []string{aliasURL}, UpstreamURL: echo.URL + "/up", Policy: "allowlist", Enabled: true, Allowed: []int64{user.ID}}
			created = request(t, adminAgent, "POST", control+"/api/sites", v, 201)
			if json.Unmarshal(created.body, &v) != nil || v.ID < 1 {
				t.Fatal("invalid site creation response")
			}
			siteEndpoint := fmt.Sprintf("%s/api/sites/%d", control, v.ID)
			t.Cleanup(func() { request(t, adminAgent, "DELETE", siteEndpoint, nil, 204) })

			target := siteURL + "/photos/2026?view=grid"
			request(t, userAgent, "POST", target, struct{}{}, 401)
			loginPage := request(t, userAgent, "GET", target, nil, 200)
			assertSiteGate(t, loginPage, siteURL)
			landing := submitLogin(t, userAgent, loginPage, control, user.Username, password)
			var me account
			current := request(t, userAgent, "GET", control+"/api/me", nil, 200)
			if json.Unmarshal(current.body, &me) != nil || me.ID != user.ID || me.Role != "user" {
				t.Fatal("ordinary user's profile does not match the logged-in account")
			}
			request(t, userAgent, "GET", control+"/api/sites", nil, 403)
			request(t, userAgent, "GET", control+"/api/users", nil, 403)
			checkLanding := func(res response) {
				t.Helper()
				if res.url.String() != target || string(res.body) != "GET /up/photos/2026?view=grid" {
					t.Fatalf("OIDC did not return the original upstream resource; got %s", res.url.Path)
				}
			}
			checkLanding(landing)
			aliasTarget := aliasURL + "/photos/alternate?view=grid"
			aliasPage := request(t, userAgent, "GET", aliasTarget, nil, 200)
			assertSiteGate(t, aliasPage, aliasURL)
			aliasLanding := visitAccount(t, userAgent, aliasPage, true)
			if aliasLanding.url.String() != aliasTarget || string(aliasLanding.body) != "GET /up/photos/alternate?view=grid" {
				t.Fatal("OIDC did not return to the requested alias")
			}
			formURL := fmt.Sprintf("%s/sites/%d", control, v.ID)
			editor := request(t, adminAgent, "GET", formURL+"/edit", nil, 200)
			updated := submitForm(t, adminAgent, editor, formURL, url.Values{
				"name": {v.Name}, "public_url": {v.PublicURL}, "upstream_url": {v.UpstreamURL},
				"visibility": {"private"}, "user_auth": {"on"}, "policy": {"allowlist"}, "enabled": {"on"}, "upstream_host_mode": {"upstream"}, "aliases": {aliasURL},
			})
			if updated.url.Path != "/sites" {
				t.Fatal("expected site list after saving the access form")
			}
			request(t, userAgent, "GET", target, nil, 403)
			v.Allowed = []int64{user.ID}
			request(t, adminAgent, "PUT", siteEndpoint, v, 200)
			checkLanding(request(t, userAgent, "GET", target, nil, 200))
			request(t, userAgent, "POST", control+"/api/logout", struct{}{}, 204)
			loginPage = request(t, userAgent, "GET", target, nil, 200)
			checkLanding(submitLogin(t, userAgent, loginPage, control, user.Username, password))

			user.Enabled = false
			request(t, adminAgent, "PUT", userEndpoint, user, 200)
			request(t, userAgent, "GET", control+"/api/me", nil, 401)
			assertSiteGate(t, request(t, userAgent, "GET", target, nil, 200), siteURL)
			login(userAgent, user.Username, password, 401)
			filtered := request(t, adminAgent, "GET", control+"/audit?"+url.Values{
				"kind": {"account_login"}, "result": {"failure"}, "method": {"account"},
				"username": {user.Username}, "ip": {"127.0.0.1/32"}, "reason": {"invalid_credentials"},
			}.Encode(), nil, 200)
			if !bytes.Contains(filtered.body, []byte("********")) || bytes.Contains(filtered.body, []byte(password)) ||
				bytes.Contains(filtered.body, []byte(`name="audit_id"`)) {
				t.Fatal("filtered failed account logins must hide all credentials")
			}
			user.Enabled = true
			request(t, adminAgent, "PUT", userEndpoint, user, 200)
			login(userAgent, user.Username, password, 200)
			checkLanding(visitAccount(t, userAgent, request(t, userAgent, "GET", target, nil, 200), true))
			deleteURL := fmt.Sprintf("%s/users/%d/delete", control, user.ID)
			request(t, userAgent, "DELETE", userEndpoint, nil, 403)
			request(t, userAgent, "GET", deleteURL, nil, 403)
			if shared {
				page := request(t, adminAgent, "GET", deleteURL, nil, 200)
				if !bytes.Contains(page.body, []byte(user.Username)) {
					t.Fatal("missing username in delete confirmation")
				}
				request(t, adminAgent, "POST", deleteURL, url.Values{}, 403)
				submitForm(t, adminAgent, page, deleteURL, url.Values{})
			} else {
				request(t, adminAgent, "DELETE", userEndpoint, nil, 204)
			}
			userDeleted = true
			request(t, adminAgent, "DELETE", userEndpoint, nil, 404)
			request(t, userAgent, "GET", control+"/api/me", nil, 401)
			assertSiteGate(t, request(t, userAgent, "GET", target, nil, 200), siteURL)
			request(t, adminAgent, "GET", deleteURL, nil, 404)
			if page := request(t, adminAgent, "GET", control+"/users", nil, 200); bytes.Contains(page.body, []byte(user.Username)) {
				t.Fatal("deleted user still listed")
			}
			if page := request(t, adminAgent, "GET", control+"/audit?kind=account_login&username="+user.Username, nil, 200); !bytes.Contains(page.body, []byte("invalid_credentials")) {
				t.Fatal("deleting a user lost their historical audit")
			}
			v.Enabled = false
			v.Allowed = nil
			request(t, adminAgent, "PUT", siteEndpoint, v, 200)
			request(t, userAgent, "GET", target, nil, 404)
		})
	}
}
