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
	ID          int64   `json:"id,omitempty"`
	Name        string  `json:"name"`
	PublicURL   string  `json:"public_url"`
	UpstreamURL string  `json:"upstream_url"`
	Policy      string  `json:"policy"`
	Enabled     bool    `json:"enabled"`
	Allowed     []int64 `json:"allowed_user_ids"`
}

type response struct {
	url  *url.URL
	body []byte
}

func request(t *testing.T, c *http.Client, method, target string, input any, want int) response {
	t.Helper()
	var body io.Reader
	if input != nil {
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
		r.Header.Set("Content-Type", "application/json")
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
		if host != "localhost" && !strings.HasSuffix(host, ".test") {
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

func startServer(t *testing.T, binary, ui string, shared bool) (controlURL string, dataPort int) {
	t.Helper()
	controlPort := availablePort(t)
	dataPort = controlPort
	if !shared {
		for dataPort == controlPort {
			dataPort = availablePort(t)
		}
	}
	controlURL = fmt.Sprintf("http://localhost:%d", controlPort)
	config := fmt.Sprintf("[control]\nlisten = \"127.0.0.1:%d\"\npublic_url = %q\nui_dir = %q\n[data]\nlisten = \"127.0.0.1:%d\"\n", controlPort, controlURL, filepath.ToSlash(ui), dataPort)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "gateway.toml")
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
				return controlURL, dataPort
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	data, _ := os.ReadFile(logFile.Name())
	t.Fatalf("gateway readiness timed out: %s", data)
	return "", 0
}

func assertLoginPage(t *testing.T, res response, control string) string {
	t.Helper()
	if "http://"+res.url.Host != control || res.url.Path != "/login" {
		t.Fatalf("expected control login page; got %s%s", res.url.Host, res.url.Path)
	}
	cont, err := url.Parse(res.url.Query().Get("continue"))
	if err != nil || cont.IsAbs() || cont.Host != "" || cont.Path != "/oidc/authorize" {
		t.Fatal("missing local OIDC authorization continuation")
	}
	return control + cont.RequestURI()
}

func TestGateway(t *testing.T) {
	keys := []string{"GATEWAY_TEST_BINARY", "GATEWAY_TEST_UI_DIR", "GATEWAY_TEST_ADMIN_PASSWORD", "DATABASE_URL"}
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
	ui, err := filepath.Abs(os.Getenv(keys[1]))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"shared", "split"} {
		t.Run(mode, func(t *testing.T) {
			shared := mode == "shared"
			control, dataPort := startServer(t, binary, ui, shared)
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
			login(adminAgent, "admin", os.Getenv(keys[2]), 200)
			tag := strconv.FormatInt(time.Now().UnixNano(), 36)
			password := "fixture-" + tag
			user := account{Username: "test-" + tag, Password: password, Role: "user", Enabled: true}
			created := request(t, adminAgent, "POST", control+"/api/users", user, 201)
			if json.Unmarshal(created.body, &user) != nil || user.ID < 1 {
				t.Fatal("invalid user creation response")
			}
			user.Password = ""
			userEndpoint := fmt.Sprintf("%s/api/users/%d", control, user.ID)
			t.Cleanup(func() { user.Enabled = false; request(t, adminAgent, "PUT", userEndpoint, user, 200) })

			echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "%s %s", r.Method, r.URL.RequestURI()) }))
			defer echo.Close()
			siteURL := fmt.Sprintf("http://nas-%s.test:%d", tag, dataPort)
			v := site{Name: "integration-" + tag, PublicURL: siteURL, UpstreamURL: echo.URL + "/up", Policy: "allowlist", Enabled: true, Allowed: []int64{user.ID}}
			created = request(t, adminAgent, "POST", control+"/api/sites", v, 201)
			if json.Unmarshal(created.body, &v) != nil || v.ID < 1 {
				t.Fatal("invalid site creation response")
			}
			siteEndpoint := fmt.Sprintf("%s/api/sites/%d", control, v.ID)
			t.Cleanup(func() { request(t, adminAgent, "DELETE", siteEndpoint, nil, 204) })

			target := siteURL + "/photos/2026?view=grid"
			request(t, userAgent, "POST", target, struct{}{}, 401)
			continuation := assertLoginPage(t, request(t, userAgent, "GET", target, nil, 200), control)
			login(userAgent, user.Username, password, 200)
			var me account
			current := request(t, userAgent, "GET", control+"/api/me", nil, 200)
			if json.Unmarshal(current.body, &me) != nil || me.ID != user.ID || me.Role != "user" {
				t.Fatal("ordinary user's profile does not match the logged-in account")
			}
			request(t, userAgent, "GET", control+"/api/sites", nil, 403)
			request(t, userAgent, "GET", control+"/api/users", nil, 403)
			finish := func(cont string) {
				t.Helper()
				res := request(t, userAgent, "GET", cont, nil, 200)
				if res.url.String() != target || string(res.body) != "GET /up/photos/2026?view=grid" {
					t.Fatalf("OIDC did not return the original upstream resource; got %s", res.url.Path)
				}
			}
			finish(continuation)
			v.Allowed = []int64{}
			request(t, adminAgent, "PUT", siteEndpoint, v, 200)
			request(t, userAgent, "GET", target, nil, 403)
			v.Allowed = []int64{user.ID}
			request(t, adminAgent, "PUT", siteEndpoint, v, 200)
			finish(target)
			request(t, userAgent, "POST", control+"/api/logout", struct{}{}, 204)
			continuation = assertLoginPage(t, request(t, userAgent, "GET", target, nil, 200), control)
			login(userAgent, user.Username, password, 200)
			finish(continuation)

			user.Enabled = false
			request(t, adminAgent, "PUT", userEndpoint, user, 200)
			request(t, userAgent, "GET", control+"/api/me", nil, 401)
			assertLoginPage(t, request(t, userAgent, "GET", target, nil, 200), control)
			login(userAgent, user.Username, password, 401)
			v.Enabled = false
			request(t, adminAgent, "PUT", siteEndpoint, v, 200)
			request(t, userAgent, "GET", target, nil, 404)
		})
	}
}
