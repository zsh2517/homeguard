package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestSilentOIDCAuthorizationValidatesRedirectAndPKCE(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	control, port := startServer(t, exe, false)
	admin := browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{
		"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD"),
	}, http.StatusOK)
	name := "oidc-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	origin := fmt.Sprintf("http://%s.test:%d", name, port)
	alias := fmt.Sprintf("http://alt-%s.test:%d", name, port)
	v := site{Name: name, PublicURL: origin, Aliases: []string{alias}, UpstreamURL: control, Policy: "authenticated", Enabled: true}
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", v, http.StatusCreated).body, &v); err != nil || v.ID == 0 {
		t.Fatal("failed to create OIDC test client")
	}
	t.Cleanup(func() {
		request(t, admin, "DELETE", fmt.Sprintf("%s/api/sites/%d", control, v.ID), nil, http.StatusNoContent)
	})
	guest := browser(t)
	guest.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	// Start from the authorization request produced by the site's normal RP entry point.
	start, err := guest.Get(alias + "/_gateway/login/account?prompt=none")
	if err != nil {
		t.Fatal(err)
	}
	start.Body.Close()
	authorization, err := start.Location()
	if err != nil || start.StatusCode != http.StatusSeeOther || authorization.Scheme+"://"+authorization.Host != control || authorization.Path != "/oidc/authorize" {
		t.Fatal("site did not initiate a silent OIDC authorization request")
	}
	query := authorization.Query()
	callback := alias + "/_gateway/oidc/callback"
	if query.Get("prompt") != "none" || query.Get("state") == "" || query.Get("code_challenge") == "" || query.Get("code_challenge_method") != "S256" || query.Get("redirect_uri") != callback {
		t.Fatal("site initiated an invalid authorization request")
	}
	for _, tc := range []struct {
		name     string
		redirect string
		noPKCE   bool
		wantErr  string
	}{
		{"registered alias", callback, false, "login_required"},
		{"registered alias without PKCE", callback, true, "invalid_request"},
		{"unregistered host", "http://other.test/_gateway/oidc/callback", false, ""},
		{"unregistered port", fmt.Sprintf("http://alt-%s.test/_gateway/oidc/callback", name), false, ""},
		{"unregistered path", alias + "/other", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authorize := *authorization
			params := authorize.Query()
			params.Set("redirect_uri", tc.redirect)
			if tc.noPKCE {
				params.Del("code_challenge")
				params.Del("code_challenge_method")
			}
			authorize.RawQuery = params.Encode()
			res, err := guest.Get(authorize.String())
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if tc.wantErr == "" {
				if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
					t.Errorf("unregistered callback returned %d with Location %q", res.StatusCode, res.Header.Get("Location"))
				}
				return
			}
			target, err := res.Location()
			if err != nil || res.StatusCode < 300 || res.StatusCode >= 400 {
				t.Fatalf("expected protocol error redirect, got HTTP %d", res.StatusCode)
			}
			reply := target.Query()
			target.RawQuery = ""
			if target.String() != callback || reply.Get("error") != tc.wantErr || reply.Get("state") != params.Get("state") || reply.Has("code") {
				t.Errorf("invalid %s response from authorization endpoint", tc.wantErr)
			}
		})
	}
}
