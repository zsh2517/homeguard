package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"homelab-gateway/internal/store"
)

// Use a separate RP library for discovery, PKCE, JWKS, ID token validation and
// UserInfo. Redirects to the registered RP are observed without contacting it.
func TestExternalProvider(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires the isolated PostgreSQL integration environment")
	}
	issuer, _ := startServer(t, exe, false)
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	st := &store.Store{DB: db}
	ctx := context.Background()
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	member := "rp-" + tag
	admin, client := browser(t), browser(t)
	request(t, admin, "POST", issuer+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	primary := "primary-" + tag + "@example.com"
	secondary := "other-" + tag + "@example.com"
	created := request(t, admin, "POST", issuer+"/api/users", map[string]any{"username": member, "password": "pass-" + tag,
		"nickname": "测试昵称", "role": "user", "enabled": true, "emails": []string{primary, secondary}, "primary_email": primary}, 201)
	var user store.User
	if err := json.Unmarshal(created.body, &user); err != nil || user.ID == 0 {
		t.Fatal("failed to create RP fixture account")
	}
	t.Cleanup(func() { request(t, admin, "DELETE", issuer+"/api/users/"+strconv.FormatInt(user.ID, 10), nil, 204) })
	request(t, client, "POST", issuer+"/api/login", map[string]string{"username": member, "password": "pass-" + tag}, 200)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Hostname() == "rp.example" {
			return http.ErrUseLastResponse
		}
		if len(via) > 8 {
			t.Fatal("unexpected interaction redirect loop")
		}
		return nil
	}
	ctx = oidc.ClientContext(ctx, client)
	op, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		Logout     string `json:"end_session_endpoint"`
		Introspect string `json:"introspection_endpoint"`
		Revoke     string `json:"revocation_endpoint"`
	}
	if err := op.Claims(&meta); err != nil || meta.Logout != issuer+"/oidc/logout" || meta.Introspect == "" || meta.Revoke == "" {
		t.Fatal("incomplete external provider discovery")
	}
	const callback = "https://rp.example/callback"
	const signedOut = "https://rp.example/signed-out?from=gateway"
	app, secret, err := st.CreateExternalApp(ctx, store.ExternalApp{Name: "外部测试应用", ClientType: "confidential", SubjectSource: "app", ConsentPolicy: "first",
		Enabled: true, AllUsers: true, RedirectURIs: []string{callback}, PostLogoutRedirectURIs: []string{signedOut}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.DeleteExternalApp(ctx, app.ClientID); err != nil {
			t.Error(err)
		}
	})
	rp := oauth2.Config{ClientID: app.ClientID, ClientSecret: secret, Endpoint: op.Endpoint(), RedirectURL: callback, Scopes: []string{"openid"}}
	rp.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	verifier := oauth2.GenerateVerifier()
	authURL := func(prompt string) string {
		opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oidc.Nonce(tag)}
		if prompt != "" {
			opts = append(opts, oauth2.SetAuthURLParam("prompt", prompt))
		}
		return rp.AuthCodeURL(tag, opts...)
	}
	result := func(res *http.Response, err error) url.Values {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		loc, err := res.Location()
		if err != nil || res.StatusCode < 300 || res.StatusCode >= 400 || loc.Host != "rp.example" || loc.Path != "/callback" || loc.Query().Get("state") != tag {
			t.Fatalf("expected RP callback, got HTTP %d at %s", res.StatusCode, res.Request.URL.Path)
		}
		return loc.Query()
	}
	if result(client.Get(authURL("none"))).Get("error") != "consent_required" {
		t.Fatal("silent request skipped first consent")
	}
	decide := func(decision, prompt string) url.Values {
		t.Helper()
		page := request(t, client, "GET", authURL(prompt), nil, 200)
		if !strings.Contains(string(page.body), "外部测试应用") {
			t.Fatal("consent page missing app name")
		}
		ticket := formValue(t, page, "ticket")
		form := url.Values{"ticket": {ticket}, "decision": {decision}}
		reply := result(client.PostForm(issuer+"/oidc/consent", form))
		request(t, client, "POST", issuer+"/oidc/consent", form, 403)
		return reply
	}
	if decide("deny", "").Get("error") != "access_denied" {
		t.Fatal("user refusal did not reach the RP")
	}
	code := decide("allow", "").Get("code")
	var outcomes int
	var expectedData bool
	err = db.QueryRowContext(ctx, `SELECT count(*), COALESCE(bool_and(actor_id=$1 AND username=$2 AND
		target_name=$4 AND request_path='' AND request_query='' AND settings_summary='' AND
		attempt_tag IS NULL AND password_id IS NULL AND source_ip IS NOT NULL),false)
		FROM audit_events WHERE target_id=$3 AND kind='external_authorization'`, user.ID, member, app.ID, app.Name).Scan(&outcomes, &expectedData)
	if err != nil || outcomes != 3 || !expectedData {
		t.Fatalf("expected exactly three final authorization outcomes with safe audit fields, got %d: %v", outcomes, err)
	}
	checkAudit := func(appFilter, actor, outcome, reason string, matches bool) {
		t.Helper()
		params := url.Values{"kind": {"external_authorization"}, "app": {appFilter}, "username": {actor}, "result": {outcome}, "reason": {reason}}
		page := request(t, admin, "GET", issuer+"/audit?"+params.Encode(), nil, 200)
		if strings.Contains(string(page.body), "没有匹配的审计记录") == matches {
			t.Fatalf("unexpected audit filter result for %s/%s", outcome, reason)
		}
	}
	checkAudit(app.Name, member, "success", "authorized", true)
	checkAudit(app.ClientID, member, "failure", "consent_denied", true)
	checkAudit(strconv.FormatInt(app.ID, 10), member, "failure", "consent_required", true)
	checkAudit(app.ClientID, "absent-"+member, "failure", "consent_denied", false)
	exchange := func(code string) *oauth2.Token {
		t.Helper()
		tok, err := rp.Exchange(ctx, code, oauth2.VerifierOption(verifier))
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	idToken := func(tok *oauth2.Token) (string, map[string]any) {
		t.Helper()
		raw, _ := tok.Extra("id_token").(string)
		id, err := op.Verifier(&oidc.Config{ClientID: app.ClientID}).Verify(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]any
		if id.Subject == "" || id.Nonce != tag || id.Claims(&claims) != nil {
			t.Fatal("invalid external ID token")
		}
		return raw, claims
	}
	_, minimal := idToken(exchange(code))
	for _, claim := range []string{"sid", "email", "nickname", "preferred_username"} {
		if _, ok := minimal[claim]; ok {
			t.Fatalf("unexpected claim %s with openid alone", claim)
		}
	}
	if result(client.Get(authURL("none"))).Get("code") == "" {
		t.Fatal("first consent was not remembered")
	}
	rp.Scopes = []string{"openid", "profile", "email"}
	if result(client.Get(authURL("none"))).Get("error") != "consent_required" {
		t.Fatal("additional scopes bypassed consent")
	}
	token := exchange(decide("allow", "").Get("code"))
	raw, full := idToken(token)
	tokenRequest := func(endpoint, value string) *http.Response {
		t.Helper()
		form := url.Values{"token": {value}, "token_type_hint": {"access_token"}}
		req, err := http.NewRequest("POST", endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(app.ClientID, secret)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK {
			res.Body.Close()
			t.Fatalf("token endpoint %s returned %d", req.URL.Path, res.StatusCode)
		}
		return res
	}
	checkActive := func(value string, want bool) {
		t.Helper()
		res := tokenRequest(meta.Introspect, value)
		defer res.Body.Close()
		var result struct {
			Active *bool `json:"active"`
		}
		if json.NewDecoder(res.Body).Decode(&result) != nil || result.Active == nil || *result.Active != want {
			t.Fatalf("expected introspection active=%v", want)
		}
	}
	checkActive(token.AccessToken, true)
	info, err := op.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if info.Claims(&profile) != nil || profile["sub"] != minimal["sub"] || full["sub"] != profile["sub"] || profile["preferred_username"] != member ||
		profile["nickname"] != "测试昵称" || profile["email"] != primary || profile["email_verified"] != false || profile["sid"] != nil {
		t.Fatal("userinfo did not respect the configured subject, profile and primary email")
	}
	// The RP still holds consent for all three scopes but requests a narrower
	// token. Check each independently observable view of that grant.
	limitedCode := result(client.Get(authURL("none"))).Get("code")
	t.Run("NarrowerTokenScope", func(t *testing.T) {
		limited, err := rp.Exchange(ctx, limitedCode, oauth2.VerifierOption(verifier), oauth2.SetAuthURLParam("scope", "openid"))
		if err != nil {
			t.Fatal(err)
		}
		idRaw, _ := limited.Extra("id_token").(string)
		id, err := op.Verifier(&oidc.Config{ClientID: app.ClientID}).Verify(ctx, idRaw)
		if err != nil {
			t.Fatal(err)
		}
		userinfo, err := op.UserInfo(ctx, oauth2.StaticTokenSource(limited))
		if err != nil {
			t.Fatal(err)
		}
		var idClaims, userClaims, introspection map[string]any
		form := url.Values{"token": {limited.AccessToken}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.Introspect, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(app.ClientID, secret)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK || id.Claims(&idClaims) != nil || userinfo.Claims(&userClaims) != nil || json.NewDecoder(res.Body).Decode(&introspection) != nil ||
			introspection["active"] != true || introspection["scope"] != "openid" {
			t.Fatal("narrowed token did not retain its effective scope")
		}
		for _, view := range []map[string]any{idClaims, userClaims, introspection} {
			if view["sub"] != full["sub"] {
				t.Fatal("narrowing scopes changed the application subject")
			}
			for _, claim := range []string{"name", "nickname", "preferred_username", "username", "email", "email_verified", "sid"} {
				if _, present := view[claim]; present {
					t.Fatalf("openid-only exchange disclosed %s", claim)
				}
			}
		}
	})
	app.ConsentPolicy = "always"
	if err := st.UpdateExternalApp(ctx, app); err != nil {
		t.Fatal(err)
	}
	if result(client.Get(authURL("none"))).Get("error") != "consent_required" {
		t.Fatal("always policy reused saved consent")
	}
	app.ConsentPolicy = "never"
	if err := st.UpdateExternalApp(ctx, app); err != nil {
		t.Fatal(err)
	}
	if decide("deny", "consent").Get("error") != "access_denied" {
		t.Fatal("explicitly requested consent was skipped")
	}
	reauth := request(t, client, "GET", authURL("login consent")+"&max_age=0", nil, 200)
	if reauth.url.Path != "/login" {
		t.Fatal("fresh authentication did not prompt for login")
	}
	pageAfterLogin := submitForm(t, client, reauth, issuer+"/login", url.Values{
		"username": {member}, "password": {"pass-" + tag}, "continue": {reauth.url.Query().Get("continue")},
	})
	approval := url.Values{"ticket": {formValue(t, pageAfterLogin, "ticket")}, "decision": {"allow"}}
	_, fresh := idToken(exchange(result(client.PostForm(issuer+"/oidc/consent", approval)).Get("code")))
	if authTime, ok := fresh["auth_time"].(float64); !ok || time.Since(time.Unix(int64(authTime), 0)) > time.Minute {
		t.Fatal("missing fresh authentication time")
	}
	unspent := result(client.Get(authURL("none"))).Get("code")
	if unspent == "" {
		t.Fatal("missing authorization code before revocation")
	}
	app.AllUsers = false
	if err := st.UpdateExternalApp(ctx, app); err != nil {
		t.Fatal(err)
	}
	if _, err := rp.Exchange(ctx, unspent, oauth2.VerifierOption(verifier)); err == nil {
		t.Fatal("redeemed a code after removal from the app")
	}
	if _, err := op.UserInfo(ctx, oauth2.StaticTokenSource(token)); err == nil {
		t.Fatal("UserInfo accepted revoked access")
	}
	checkActive(token.AccessToken, false)
	if result(client.Get(authURL("none"))).Get("error") != "access_denied" {
		t.Fatal("removed user received new access")
	}
	checkAudit(app.ClientID, member, "failure", "app_access_denied", true)
	app.AllUsers = true
	if err := st.UpdateExternalApp(ctx, app); err != nil {
		t.Fatal(err)
	}
	if _, err := op.UserInfo(ctx, oauth2.StaticTokenSource(token)); err == nil {
		t.Fatal("restoring access revived an old token")
	}
	revoked := exchange(result(client.Get(authURL("none"))).Get("code"))
	tokenRequest(meta.Revoke, revoked.AccessToken).Body.Close()
	checkActive(revoked.AccessToken, false)
	active := exchange(result(client.Get(authURL("none"))).Get("code"))
	logout := url.Values{"id_token_hint": {raw}, "state": {tag}, "post_logout_redirect_uri": {signedOut}}
	bad := url.Values{"client_id": {app.ClientID}, "post_logout_redirect_uri": {"https://rp.example/other"}}
	request(t, client, "GET", meta.Logout+"?"+bad.Encode(), nil, 400)
	page := request(t, client, "GET", meta.Logout+"?"+logout.Encode(), nil, 200)
	form := url.Values{"decision": {"logout"}, "ticket": {formValue(t, page, "ticket")}}
	request(t, browser(t), "POST", meta.Logout, form, 403)
	res, err := client.PostForm(meta.Logout, form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	dest, err := res.Location()
	if err != nil || dest.Host != "rp.example" || dest.Path != "/signed-out" || dest.Query().Get("state") != tag || dest.Query().Get("from") != "gateway" {
		t.Fatal("wrong registered post-logout destination")
	}
	if _, err := op.UserInfo(ctx, oauth2.StaticTokenSource(active)); err == nil {
		t.Fatal("token remained active after logout")
	}
	if result(client.Get(authURL("none"))).Get("error") != "login_required" {
		t.Fatal("gateway session survived logout")
	}
	checkAudit(app.ClientID, "", "failure", "login_required", true)
}
