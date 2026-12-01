package integration

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

type testExternalProvider struct {
	server   *httptest.Server
	mode     atomic.Value
	requests atomic.Int64
}

func newTestExternalProvider(t *testing.T, email string) *testExternalProvider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "test"))
	if err != nil {
		t.Fatal(err)
	}
	p := &testExternalProvider{}
	p.mode.Store("signed-email")
	var codes sync.Map
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests.Add(1)
		origin := "http://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		out := json.NewEncoder(w)
		mode := p.mode.Load().(string)
		if mode == "offline" {
			w.WriteHeader(503)
			return
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			out.Encode(map[string]any{"issuer": origin, "authorization_endpoint": origin + "/authorize", "token_endpoint": origin + "/token", "jwks_uri": origin + "/keys", "userinfo_endpoint": origin + "/userinfo", "id_token_signing_alg_values_supported": []string{"ES256"}})
		case "/keys":
			out.Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "ES256", Use: "sig"}}})
		case "/authorize":
			q := r.URL.Query()
			if q.Get("client_id") != "gateway-test" || q.Get("response_type") != "code" || q.Get("nonce") == "" || q.Get("state") == "" ||
				q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("scope") != "openid email" {
				http.Error(w, "incomplete authorization request", 400)
				return
			}
			code := rand.Text()
			codes.Store(code, q)
			callback, err := url.Parse(q.Get("redirect_uri"))
			if err != nil || callback.Hostname() != "localhost" || callback.Path != "/login/external/test/callback" {
				http.Error(w, "bad callback", 400)
				return
			}
			callback.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {origin}}.Encode()
			http.Redirect(w, r, callback.String(), 302)
		case "/token":
			start, ok := codes.LoadAndDelete(r.FormValue("code"))
			id, secret, basic := r.BasicAuth()
			if !ok || !basic || id != "gateway-test" || secret != "development-fixture" {
				http.Error(w, "invalid code or client", 400)
				return
			}
			q := start.(url.Values)
			if r.FormValue("grant_type") != "authorization_code" || r.FormValue("redirect_uri") != q.Get("redirect_uri") ||
				oauth2.S256ChallengeFromVerifier(r.FormValue("code_verifier")) != q.Get("code_challenge") {
				http.Error(w, "invalid PKCE", 400)
				return
			}
			claims := map[string]any{"iss": origin, "aud": id, "sub": "test-account", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": q.Get("nonce")}
			switch mode {
			case "wrong-nonce":
				claims["nonce"] = "wrong"
			case "wrong-audience":
				claims["aud"] = "someone-else"
			case "signed-email":
				claims["email"], claims["email_verified"] = strings.ToUpper(email), true
			}
			token, err := jwt.Signed(signer).Claims(claims).Serialize()
			if err != nil {
				http.Error(w, "cannot sign", 500)
				return
			}
			out.Encode(map[string]any{"token_type": "Bearer", "access_token": "fixture-access", "id_token": token})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer fixture-access" {
				http.Error(w, "invalid access token", 401)
				return
			}
			sub := "test-account"
			if mode == "wrong-subject" {
				sub = "other-user"
			}
			out.Encode(map[string]any{"sub": sub, "email": email, "email_verified": mode != "unverified"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.server.Close)
	return p
}

func TestExternalLogin(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	tag := rand.Text()
	username, email := "ext-"+tag, tag+"@example.com"
	p := newTestExternalProvider(t, email)
	t.Setenv("GATEWAY_TEST_EXTERNAL_SECRET", "development-fixture")
	extra := fmt.Sprintf("\n[[external_oidc]]\nid='test'\nname='Test Provider'\nissuer='%s'\nclient_id='gateway-test'\nclient_secret_env='GATEWAY_TEST_EXTERNAL_SECRET'\n", p.server.URL)
	origin, _ := startServer(t, exe, false, extra)
	admin, user := browser(t), browser(t)
	request(t, admin, "POST", origin+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	credentials := map[string]string{"username": username, "password": "test-" + tag}
	var u account
	if err := json.Unmarshal(request(t, admin, "POST", origin+"/api/users", map[string]any{"username": username, "password": credentials["password"], "emails": []string{tag + "-other@example.com", email}}, 201).body, &u); err != nil || u.ID == 0 {
		t.Fatal("could not create external fixture")
	}
	accountURL := fmt.Sprintf("%s/api/users/%d", origin, u.ID)
	t.Cleanup(func() { request(t, admin, "DELETE", accountURL, nil, 204) })
	request(t, user, "POST", origin+"/api/login", credentials, 200)
	profile := request(t, user, "GET", origin+"/profile", nil, 200)
	if !bytes.Contains(profile.body, []byte("/profile/external/test")) {
		t.Fatal("provider opt-in missing")
	}
	csrf := formValue(t, profile, "csrf_token")

	type attempt struct {
		client   *http.Client
		callback string
	}
	begin := func(t *testing.T, next string) attempt {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Jar: jar, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		login := request(t, client, "GET", origin+"/login", nil, 200)
		if !bytes.Contains(login.body, []byte("/login/external/test")) {
			t.Fatal("external sign-in button missing")
		}
		form := url.Values{"csrf_token": {formValue(t, login, "csrf_token")}, "continue": {next}}
		res, err := client.PostForm(origin+"/login/external/test", form)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 303 {
			t.Fatalf("could not start OIDC: %d", res.StatusCode)
		}
		loc, err := res.Location()
		if err != nil || !strings.HasPrefix(loc.String(), p.server.URL+"/authorize?") {
			t.Fatal("no redirect to selected provider")
		}
		res, err = client.Get(loc.String())
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 302 {
			t.Fatalf("provider rejected authorization: %d", res.StatusCode)
		}
		callback, err := res.Location()
		if err != nil {
			t.Fatal(err)
		}
		return attempt{client, callback.String()}
	}
	// The browser binding and registered callback both belong to the canonical
	// host, even if the split control port was first opened under another name.
	next := "/oidc/authorize?client_id=site-regression"
	alias := strings.Replace(origin, "localhost", "alias.test", 1)
	onAlias := browser(t)
	page := request(t, onAlias, "GET", alias+"/login", nil, 200)
	page = request(t, onAlias, "POST", alias+"/login/external/test", url.Values{"csrf_token": {formValue(t, page, "csrf_token")}, "continue": {next}}, 200)
	if page.url.Scheme+"://"+page.url.Host != origin || page.url.Path != "/login" || page.url.Query().Get("continue") != next {
		t.Fatal("external login on an alias did not continue on the registered origin")
	}
	if p.requests.Load() != 0 {
		t.Fatal("provider contacted before selecting external login")
	}
	beforeEnable := begin(t, "")
	request(t, beforeEnable.client, "GET", beforeEnable.callback, nil, 403)
	request(t, user, "POST", origin+"/profile/external/test", url.Values{"enabled": {"true"}}, 403)
	request(t, user, "POST", origin+"/profile/external/test", url.Values{"csrf_token": {csrf}, "enabled": {"true"}}, 200)

	// The callback is bound to the browser that started it and consumes the
	// request only once. The data-plane OIDC continuation survives both hops.
	a := begin(t, next)
	request(t, browser(t), "GET", a.callback, nil, 400)
	res, err := a.client.Get(a.callback)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 303 || res.Header.Get("Location") != next {
		t.Fatal("successful callback lost continuation")
	}
	request(t, a.client, "GET", a.callback, nil, 400)
	var me account
	if err := json.Unmarshal(request(t, a.client, "GET", origin+"/api/me", nil, 200).body, &me); err != nil || me.ID != u.ID {
		t.Fatal("external session belongs to the wrong account")
	}
	for _, tc := range []struct {
		mode   string
		status int
	}{
		{"userinfo", 303}, {"wrong-subject", 401}, {"wrong-nonce", 401}, {"wrong-audience", 401}, {"unverified", 401},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			p.mode.Store(tc.mode)
			a := begin(t, "")
			request(t, a.client, "GET", a.callback, nil, tc.status)
			if tc.status != 303 {
				request(t, a.client, "GET", origin+"/api/me", nil, 401)
			}
		})
	}
	p.mode.Store("offline")
	before := p.requests.Load()
	request(t, a.client, "GET", origin+"/profile", nil, 200)
	request(t, a.client, "GET", origin+"/api/me", nil, 200)
	if p.requests.Load() != before {
		t.Fatal("local sessions contacted the external provider")
	}
	p.mode.Store("signed-email")
	pending := begin(t, "")
	request(t, user, "POST", origin+"/profile/external/test", url.Values{"csrf_token": {csrf}, "enabled": {"false"}}, 200)
	request(t, pending.client, "GET", pending.callback, nil, 403)
	request(t, user, "POST", origin+"/profile/external/test", url.Values{"csrf_token": {csrf}, "enabled": {"true"}}, 200)
	pending = begin(t, "")
	// Removing the last address withdraws opt-in even after re-adding it.
	request(t, user, "POST", origin+"/profile/emails", url.Values{"csrf_token": {csrf}, "emails": {""}}, 200)
	request(t, user, "POST", origin+"/profile/external/test", url.Values{"csrf_token": {csrf}, "enabled": {"true"}}, 400)
	request(t, user, "POST", origin+"/profile/emails", url.Values{"csrf_token": {csrf}, "emails": {email}}, 200)
	request(t, pending.client, "GET", pending.callback, nil, 403)
	request(t, user, "POST", origin+"/profile/external/test", url.Values{"csrf_token": {csrf}, "enabled": {"true"}}, 200)
	pending = begin(t, "")
	request(t, admin, "PUT", accountURL, map[string]any{"username": username, "role": "user", "enabled": false}, 200)
	request(t, pending.client, "GET", pending.callback, nil, 403)
	request(t, a.client, "GET", origin+"/api/me", nil, 401)
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var success, changes int
	if err = db.QueryRow(`SELECT (SELECT count(*) FROM audit_events WHERE kind='account_login' AND method='external_oidc' AND result='success' AND username=$1),
		(SELECT count(*) FROM audit_events WHERE operation='user.external_login' AND actor_id=$2 AND result='success')`, username, u.ID).Scan(&success, &changes); err != nil || success != 2 || changes != 4 {
		t.Fatalf("external audit: %d successful logins, %d changes: %v", success, changes, err)
	}
}
