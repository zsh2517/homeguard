package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"homelab-gateway/internal/store"
)

func TestExternalPublicClientPKCE(t *testing.T) {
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
	client := browser(t)
	request(t, client, "POST", issuer+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, http.StatusOK)
	ctx := oidc.ClientContext(context.Background(), client)
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		Challenges []string `json:"code_challenge_methods_supported"`
		Grants     []string `json:"grant_types_supported"`
	}
	if err := provider.Claims(&metadata); err != nil || !slices.Equal(metadata.Challenges, []string{"S256"}) || slices.Contains(metadata.Grants, "refresh_token") {
		t.Fatalf("unexpected discovery algorithms/grants: %v, %v", metadata.Challenges, metadata.Grants)
	}
	// Sharing a callback isolates the client ID check from redirect URI validation.
	const callback = "https://public-rp.example/callback"
	create := func(name string) oauth2.Config {
		t.Helper()
		app, secret, err := st.CreateExternalApp(ctx, store.ExternalApp{
			Name: name, ClientType: "public", SubjectSource: "app", ConsentPolicy: "never",
			Enabled: true, AllUsers: true, RedirectURIs: []string{callback},
		})
		if err != nil || secret != "" {
			t.Fatalf("public registration: error %v, unexpected secret %t", err, secret != "")
		}
		t.Cleanup(func() {
			if err := st.DeleteExternalApp(ctx, app.ClientID); err != nil {
				t.Error(err)
			}
		})
		return oauth2.Config{ClientID: app.ClientID, Endpoint: provider.Endpoint(), RedirectURL: callback, Scopes: []string{"openid"}}
	}
	first, second := create("公共客户端 A"), create("公共客户端 B")
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	authorize := func(opts ...oauth2.AuthCodeOption) url.Values {
		t.Helper()
		state := oauth2.GenerateVerifier()
		res, err := client.Get(first.AuthCodeURL(state, opts...))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		dest, err := res.Location()
		if err != nil || res.StatusCode < 300 || res.StatusCode >= 400 {
			t.Fatalf("expected callback, got HTTP %d", res.StatusCode)
		}
		params := dest.Query()
		dest.RawQuery = ""
		if dest.String() != callback || params.Get("state") != state {
			t.Fatal("incorrect OIDC callback or state")
		}
		return params
	}
	verifier := oauth2.GenerateVerifier()
	for _, opts := range [][]oauth2.AuthCodeOption{nil, {oauth2.SetAuthURLParam("code_challenge_method", "plain"), oauth2.SetAuthURLParam("code_challenge", verifier)}} {
		params := authorize(opts...)
		if params.Get("error") != "invalid_request" || params.Has("code") {
			t.Fatal("public authorization without S256 should return invalid_request")
		}
	}
	freshCode := func() string {
		t.Helper()
		code := authorize(oauth2.S256ChallengeOption(verifier)).Get("code")
		if code == "" {
			t.Fatal("authorization with S256 did not issue a code")
		}
		return code
	}
	exchangeForm := func(id, code, proof string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {id}, "redirect_uri": {callback}, "code_verifier": {proof}}
	}
	type tokenResponse struct {
		Error   string `json:"error"`
		Access  string `json:"access_token"`
		IDToken string `json:"id_token"`
		Refresh string `json:"refresh_token"`
	}
	token := func(form url.Values, status int) tokenResponse {
		t.Helper()
		var response tokenResponse
		body := request(t, client, "POST", first.Endpoint.TokenURL, form, status).body
		if err := json.Unmarshal(body, &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	for _, form := range []url.Values{
		exchangeForm(second.ClientID, freshCode(), verifier),
		exchangeForm(first.ClientID, freshCode(), oauth2.GenerateVerifier()),
	} {
		denied := token(form, http.StatusBadRequest)
		if denied.Error != "invalid_grant" || denied.Access != "" || denied.IDToken != "" {
			t.Errorf("incorrect grant rejection: %q", denied.Error)
		}
	}
	// The public client authenticates the exchange with its verifier alone.
	granted := token(exchangeForm(first.ClientID, freshCode(), verifier), http.StatusOK)
	if granted.Error != "" || granted.Access == "" || granted.IDToken == "" || granted.Refresh != "" {
		t.Fatal("unexpected tokens returned by public authorization code flow")
	}
	if _, err := provider.Verifier(&oidc.Config{ClientID: first.ClientID}).Verify(ctx, granted.IDToken); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Verifier(&oidc.Config{ClientID: second.ClientID}).Verify(ctx, granted.IDToken); err == nil {
		t.Fatal("another client accepted the ID token audience")
	}
	refresh := token(url.Values{"grant_type": {"refresh_token"}, "client_id": {first.ClientID}, "refresh_token": {"unused-fixture"}}, http.StatusBadRequest)
	if refresh.Error != "unsupported_grant_type" || refresh.Access != "" {
		t.Errorf("unexpected refresh response: %q", refresh.Error)
	}
}
