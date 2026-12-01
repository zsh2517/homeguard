package integration

import (
	"crypto/rand"
	"encoding/base64"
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

	jose "github.com/go-jose/go-jose/v4"
)

// Both receivers expose httpbin's GET /headers response. The optional port
// runs the same assertions against a private httpbin on the loopback interface.
func identityReceiver(t *testing.T) string {
	t.Helper()
	if port := os.Getenv("GATEWAY_TEST_HTTPBIN_PORT"); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			t.Fatal("invalid local httpbin port")
		}
		return "http://127.0.0.1:" + strconv.Itoa(n)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /headers", func(w http.ResponseWriter, r *http.Request) {
		headers := map[string]string{}
		for k, values := range r.Header {
			headers[k] = strings.Join(values, ", ")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"headers": headers})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL
}

func upstreamHeaders(t *testing.T, client *http.Client, target string) map[string]string {
	t.Helper()
	r, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"X-Example-UID", "X-Homeguard-UID", "X-Homeguard-Email", "X-Homeguard-Password"} {
		r.Header.Add(name, "spoof-one")
		r.Header.Add(name, "spoof-two")
	}
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var result struct{ Headers map[string]string }
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&result) != nil || result.Headers == nil {
		t.Fatalf("expected upstream headers, got HTTP %d at %s", res.StatusCode, res.Request.URL.Path)
	}
	h := map[string]string{}
	for k, v := range result.Headers {
		h[strings.ToLower(k)] = v
	}
	if _, ok := h["x-homeguard-uid"]; ok {
		t.Fatal("upstream received the default name of a renamed header")
	}
	return h
}

func TestUpstreamIdentity(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	control, port := startServer(t, exe, false)
	admin, member, visitor := browser(t), browser(t), browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	name, email, loginPass := "echo-"+tag, tag+"@example.test", "login-"+tag
	var user account
	input := map[string]any{"username": name, "password": loginPass, "emails": []string{email}}
	if json.Unmarshal(request(t, admin, "POST", control+"/api/users", input, 201).body, &user) != nil || user.ID == 0 {
		t.Fatal("missing account fixture")
	}
	t.Cleanup(func() { request(t, admin, "DELETE", fmt.Sprintf("%s/api/users/%d", control, user.ID), nil, 204) })
	origin := fmt.Sprintf("http://identity-%s.test:%d", tag, port)
	fields := map[string]any{"enabled": true, "uid": map[string]any{"enabled": true, "name": "X-Example-UID"}}
	for _, field := range []string{"username", "email", "password_id", "password_name", "password", "data"} {
		fields[field] = map[string]bool{"enabled": true}
	}
	config := map[string]any{"name": tag, "public_url": origin, "upstream_url": identityReceiver(t), "policy": "public", "identity_headers": fields}
	var saved site
	if json.Unmarshal(request(t, admin, "POST", control+"/api/sites", config, 201).body, &saved) != nil || saved.ID == 0 {
		t.Fatal("missing site fixture")
	}
	sitePath := fmt.Sprintf("/sites/%d", saved.ID)
	endpoint := control + "/api" + sitePath
	t.Cleanup(func() { request(t, admin, "DELETE", endpoint, nil, 204) })
	target := origin + "/headers?check=identity"
	headers := upstreamHeaders(t, visitor, target)
	verify := func(headers map[string]string, uid int64, username, address, method string, passID int64, passName, pass string) {
		t.Helper()
		id := ""
		if passID > 0 {
			id = strconv.FormatInt(passID, 10)
		}
		for k, want := range map[string]string{
			"x-example-uid": strconv.FormatInt(uid, 10), "x-homeguard-username": username, "x-homeguard-email": address,
			"x-homeguard-password-id": id, "x-homeguard-password-name": passName, "x-homeguard-password": pass,
		} {
			if got, ok := headers[k]; !ok || got != want {
				t.Errorf("wrong %s header for %s", k, method)
			}
		}
		var data struct {
			SiteID       int64     `json:"site_id"`
			UID          int64     `json:"uid"`
			Username     string    `json:"username"`
			Email        string    `json:"email"`
			Method       string    `json:"method"`
			PasswordID   int64     `json:"password_id"`
			PasswordName string    `json:"password_name"`
			IssuedAt     time.Time `json:"issued_at"`
		}
		raw := headers["x-homeguard-data"]
		if json.Unmarshal([]byte(raw), &data) != nil || data.UID != uid || data.SiteID != saved.ID || data.Method != method ||
			data.Username != username || data.Email != address || data.PasswordID != passID || data.PasswordName != passName || data.IssuedAt.IsZero() {
			t.Errorf("wrong identity JSON for %s", method)
		}
		if (pass != "" && strings.Contains(raw, pass)) || strings.Contains(raw, loginPass) {
			t.Fatal("credential included in the complete identity JSON")
		}
	}
	verify(headers, 0, "", "", "anonymous", 0, "", "")
	config["policy"], config["user_auth"], config["password_auth"] = "authenticated", true, true
	request(t, admin, "PUT", endpoint, config, 200)
	submitLogin(t, member, request(t, member, "GET", target, nil, 200), control, name, loginPass)
	verify(upstreamHeaders(t, member, target), user.ID, name, email, "account", 0, "", "")

	pass, label := "site-"+tag, "Echo fixture"
	editor := request(t, admin, "GET", control+sitePath+"/edit", nil, 200)
	editor = submitForm(t, admin, editor, control+sitePath+"/passwords", url.Values{"name": {label}, "password": {pass}})
	action := sitePasswordAction(t, sitePath, editor)
	parts := strings.Split(action, "/")
	id, err := strconv.ParseInt(parts[len(parts)-1], 10, 64)
	if err != nil || id == 0 {
		t.Fatal("missing password ID")
	}
	gate := request(t, visitor, "GET", target, nil, 200)
	request(t, visitor, "POST", origin+"/_gateway/login", url.Values{"csrf_token": {formValue(t, gate, "csrf_token")}, "return": {gate.url.Query().Get("return")}, "password": {pass}}, 200)
	verify(upstreamHeaders(t, visitor, target), -1, "", "", "password", id, label, pass)

	var key [32]byte
	rand.Read(key[:])
	config["identity_header_key"] = base64.RawURLEncoding.EncodeToString(key[:])
	out := request(t, admin, "PUT", endpoint, config, 200)
	if strings.Contains(string(out.body), config["identity_header_key"].(string)) {
		t.Fatal("site JSON includes the encryption key")
	}
	delete(config, "identity_header_key")
	encrypted := upstreamHeaders(t, visitor, target)
	for k, token := range encrypted {
		if k != "x-example-uid" && !strings.HasPrefix(k, "x-homeguard-") {
			continue
		}
		obj, err := jose.ParseEncryptedCompact(token, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A256GCM})
		if err != nil {
			t.Fatalf("invalid JWE on %s: %v", k, err)
		}
		plain, err := obj.Decrypt(key[:])
		if err != nil || obj.Header.ExtraHeaders["field"] != k || obj.Header.ExtraHeaders["cty"] != "application/json" {
			t.Fatalf("JWE field binding or integrity failure on %s", k)
		}
		if k == "x-homeguard-data" {
			encrypted[k] = string(plain)
		} else {
			var value string
			if err := json.Unmarshal(plain, &value); err != nil {
				t.Fatalf("invalid JSON string on %s", k)
			}
			encrypted[k] = value
		}
	}
	verify(encrypted, -1, "", "", "password", id, label, pass)
	fields["password"] = map[string]bool{"enabled": false}
	config["clear_identity_header_key"] = true
	request(t, admin, "PUT", endpoint, config, 200)
	selective := upstreamHeaders(t, visitor, target)
	if _, present := selective["x-homeguard-password"]; present || selective["x-homeguard-password-id"] != strconv.FormatInt(id, 10) {
		t.Fatal("disabling the password field failed to preserve independent ID forwarding")
	}
	fields["enabled"] = false
	request(t, admin, "PUT", endpoint, config, 200)
	for k := range upstreamHeaders(t, visitor, target) {
		if strings.HasPrefix(k, "x-homeguard-") || k == "x-example-uid" {
			t.Fatalf("disabled forwarding exposed %s", k)
		}
	}
}
