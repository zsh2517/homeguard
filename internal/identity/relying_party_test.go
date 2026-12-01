package identity

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/oauth2"
	"homelab-gateway/internal/store"
)

func TestLoginBindsCallbackAndPKCEToSite(t *testing.T) {
	s := Service{issuer: "http://gateway.home:9000"}
	cfg := s.oauth(store.Site{ID: 15, PublicURL: "http://app.home:9001"})
	verifier := oauth2.GenerateVerifier()
	target, err := url.Parse(cfg.AuthCodeURL("state", oauth2.S256ChallengeOption(verifier)))
	if err != nil {
		t.Fatal(err)
	}
	if target.Host != "gateway.home:9000" || target.Path != authorizePath {
		t.Fatalf("unexpected issuer URL: %s", target)
	}
	for key, want := range map[string]string{"client_id": "15", "response_type": "code", "scope": "openid", "redirect_uri": "http://app.home:9001" + CallbackPath, "code_challenge_method": "S256", "code_challenge": oauth2.S256ChallengeFromVerifier(verifier)} {
		if got := target.Query().Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestCallbackRejectsUnboundStateAndNeverProxies(t *testing.T) {
	r := httptest.NewRequest("GET", "http://app.home"+CallbackPath+"?state="+strings.Repeat("a", 43), nil)
	w := httptest.NewRecorder()
	if new(Service).Admit(w, r, store.Site{Enabled: true, Policy: "public"}) != nil || w.Code != 400 {
		t.Fatalf("callback status %d", w.Code)
	}
}

func TestUnauthenticatedPostIsNotReplayed(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "http://app.home/upload", strings.NewReader("payload"))
	if new(Service).Admit(w, req, store.Site{Enabled: true, Policy: "allowlist"}) != nil || w.Code != 401 || w.Header().Get("Location") != "" {
		t.Fatal("unexpected redirect or upstream access")
	}
}

func TestTokenBackChannelOnlyAcceptsExactDestination(t *testing.T) {
	endpoint := "http://gateway.home:9000" + tokenPath
	calls := 0
	transport := localTokenEndpoint{endpoint, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.RequestURI != tokenPath {
			t.Errorf("unexpected path: %s", r.RequestURI)
		}
		w.WriteHeader(http.StatusOK)
	})}
	for _, target := range []string{"http://app.home" + tokenPath, endpoint + "?other", "http://gateway.home:9000/oidc/jwks"} {
		req, _ := http.NewRequest(http.MethodPost, target, strings.NewReader(""))
		if _, err := transport.RoundTrip(req); err == nil {
			t.Fatalf("accepted %s", target)
		}
	}
	req, _ := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(""))
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if calls != 1 || resp.StatusCode != 200 {
		t.Fatalf("unexpected forwarded calls %d", calls)
	}
}
