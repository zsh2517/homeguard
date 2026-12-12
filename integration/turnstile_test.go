package integration

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/control"
	"homelab-gateway/internal/store"
)

type siteverifyTransport struct {
	calls int
	token string
}

func (m *siteverifyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != "https://challenges.cloudflare.com/turnstile/v0/siteverify" || r.FormValue("secret") != "integration-key" || r.FormValue("response") != m.token {
		return nil, fmt.Errorf("unexpected outgoing CAPTCHA request")
	}
	m.calls++
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"success":true,"hostname":"localhost","action":"login"}`)), Header: make(http.Header)}, nil
}

func TestTurnstileActions(t *testing.T) {
	binary := os.Getenv("GATEWAY_TEST_BINARY")
	if binary == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("global authentication settings are tested in the isolated CI database")
	}
	controlURL, port := startServer(t, binary, true, `
[[external_oidc]]
id="captcha-test"
name="CAPTCHA test"
issuer="https://invalid.example"
client_id="test"
`)
	admin, guest := browser(t), browser(t)
	login := map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}
	request(t, admin, "POST", controlURL+"/api/login", login, 200)
	settingsURL := controlURL + "/system/captcha"
	csrf := formValue(t, request(t, admin, "GET", settingsURL, nil, 200), "csrf_token")
	defer request(t, admin, "POST", settingsURL, url.Values{"csrf_token": {csrf}}, 200)
	// Session-established administration remains available when login CAPTCHA is on.
	save := func(switches ...string) response {
		f := url.Values{"csrf_token": {csrf}, "site_key": {"integration-site"}, "secret_key": {"integration-key"}}
		for _, s := range switches {
			f.Set(s, "on")
		}
		res := request(t, admin, "POST", settingsURL, f, 200)
		if bytes.Contains(res.body, []byte("integration-key")) {
			t.Fatal("settings disclosed the secret key")
		}
		return res
	}
	domain := fmt.Sprintf("captcha-%d.test", time.Now().UnixNano())
	siteURL := fmt.Sprintf("http://%s:%d", domain, port)
	row := request(t, admin, "POST", controlURL+"/api/sites", map[string]any{"name": "captcha test", "public_url": siteURL, "upstream_url": controlURL, "enabled": true, "policy": "authenticated", "user_auth": true, "password_auth": true}, 201)
	var site site
	if err := json.Unmarshal(row.body, &site); err != nil {
		t.Fatal(err)
	}
	defer request(t, admin, "DELETE", fmt.Sprintf("%s/api/sites/%d", controlURL, site.ID), nil, 204)
	hasWidget := func(path string, want bool) response {
		page := request(t, guest, "GET", path, nil, 200)
		if bytes.Contains(page.body, []byte(`class="cf-turnstile"`)) != want {
			t.Fatalf("incorrect widget visibility at %s", path)
		}
		return page
	}
	save("registration")
	page := hasWidget(controlURL+"/register", true)
	r := request(t, guest, "POST", controlURL+"/register", url.Values{"csrf_token": {formValue(t, page, "csrf_token")}, "invite": {"sample-invitation"}, "username": {"anonymous"}}, 403)
	if !bytes.Contains(r.body, []byte("人机验证")) || !bytes.Contains(r.body, []byte(`value="anonymous"`)) || !bytes.Contains(r.body, []byte(`value="sample-invitation"`)) {
		t.Fatal("registration must require CAPTCHA and preserve the submitted username and invite")
	}
	hasWidget(controlURL+"/login", false)
	hasWidget(siteURL+"/_gateway/login", false)
	save("site_password")
	hasWidget(controlURL+"/register", false)
	page = hasWidget(siteURL+"/_gateway/login", true)
	if bytes.Contains(page.body, []byte(`src="https://challenges.cloudflare.com`)) {
		t.Fatal("an automatic account check eagerly loaded the password CAPTCHA")
	}
	r = request(t, guest, "POST", siteURL+"/_gateway/login", url.Values{"csrf_token": {formValue(t, page, "csrf_token")}, "return": {"/"}, "password": {"testing"}}, 403)
	if !bytes.Contains(r.body, []byte("人机验证")) {
		t.Fatal("site password form did not require CAPTCHA")
	}
	save("login")
	hasWidget(siteURL+"/_gateway/login", false)
	// Turning on CAPTCHA at the OP must preserve prompt=none when the user
	// already has a control session, and protect an interactive OIDC continuation.
	gate := request(t, admin, "GET", siteURL+"/healthz", nil, 200)
	silent := visitAccount(t, admin, gate, true)
	if silent.url.Path != "/healthz" || silent.url.Host != gate.url.Host {
		t.Fatal("silent OIDC interrupted by CAPTCHA")
	}
	interactive := visitAccount(t, guest, request(t, guest, "GET", siteURL+"/healthz", nil, 200), false)
	assertLoginPage(t, interactive, controlURL)
	if !bytes.Contains(interactive.body, []byte(`class="cf-turnstile"`)) {
		t.Fatal("interactive OIDC login omitted CAPTCHA")
	}
	httpPage, err := guest.Get(interactive.url.String())
	if err != nil {
		t.Fatal(err)
	}
	httpPage.Body.Close()
	policy := httpPage.Header.Get("Content-Security-Policy")
	if !strings.Contains(policy, "script-src 'self' https://challenges.cloudflare.com") || !strings.Contains(policy, "frame-src https://challenges.cloudflare.com") || strings.Contains(policy, "form-action 'self'") {
		t.Fatal("incorrect widget or OIDC redirect CSP")
	}
	page = hasWidget(controlURL+"/login", true)
	f := url.Values{"csrf_token": {formValue(t, page, "csrf_token")}, "username": {"admin"}, "password": {login["password"]}}
	for _, path := range []string{"/login", "/login/external/captcha-test", "/passkeys/login/begin"} {
		f.Set("mode", "named")
		request(t, guest, "POST", controlURL+path, f, 403)
	}
	request(t, guest, "POST", controlURL+"/api/login", login, 403)
	request(t, guest, "GET", controlURL+"/api/me", nil, 401)

	// Exercise the real JSON login handler, sealed secret and redemption table.
	// Redirect only this test process's outbound HTTP to the provider fixture.
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	transport := &siteverifyTransport{token: fmt.Sprintf("integration-token-%d", time.Now().UnixNano())}
	oldTransport := http.DefaultTransport
	http.DefaultTransport = transport
	defer func() { http.DefaultTransport = oldTransport }()
	api := control.New(&store.Store{DB: db}, "localhost")
	login["cf-turnstile-response"] = transport.token
	input, err := json.Marshal(login)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{200, 403} {
		req := httptest.NewRequest("POST", controlURL+"/api/login", bytes.NewReader(input))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("JSON CAPTCHA login status %d, want %d", w.Code, want)
		}
		if (len(w.Result().Cookies()) > 0) != (want == 200) {
			t.Fatal("incorrect local session issuance")
		}
	}
	if transport.calls != 2 {
		t.Fatal("Siteverify was not contacted for each token")
	}
}
