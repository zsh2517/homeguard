package identity

import (
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/luikyv/go-oidc/pkg/goidc"
	"github.com/luikyv/go-oidc/pkg/provider"
	"golang.org/x/crypto/bcrypt"
	"homelab-gateway/internal/store"
)

const (
	authorizePath = "/oidc/authorize"
	tokenPath     = "/oidc/token"
	CallbackPath  = "/_gateway/oidc/callback"
)

type Service struct {
	formKey    []byte
	db         repository
	issuer     string
	provider   http.Handler
	client     *http.Client
	publicKeys oidc.KeySet
}

func New(db *sql.DB, issuer string) (*Service, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	key, err := loadKey(ctx, db)
	if err != nil {
		return nil, err
	}
	repo := repository{&store.Store{DB: db}}
	keys := goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{{
		Key: key, Use: "sig", Algorithm: "RS256",
		KeyID: digest(string(x509.MarshalPKCS1PublicKey(&key.PublicKey))),
	}}}
	svc := &Service{formKey: []byte(randomValue()), db: repo, issuer: issuer, publicKeys: &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}}
	external := goidc.NewPolicy("external", func(_ *http.Request, _ *goidc.AuthnSession, c *goidc.Client) bool {
		return isExternalClient(c.ID)
	}, svc.externalAccountPolicy)
	policy := goidc.NewPolicy("gateway", func(*http.Request, *goidc.AuthnSession, *goidc.Client) bool { return true },
		accountPolicy(repo, issuer))
	config := provider.Config{
		Issuer: issuer, Manager: repo,
		JWKS:        func(context.Context) (goidc.JSONWebKeySet, error) { return keys, nil },
		IDTokenAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgRS256},
	}
	op, err := provider.New(config,
		provider.WithNoneAuthn(),
		provider.WithSecretBasicAuthn(),
		provider.WithClientSecretVerifier(func(_ context.Context, stored, presented string) error {
			return bcrypt.CompareHashAndPassword([]byte(stored), []byte(presented))
		}),
		provider.WithScopes(goidc.ScopeOpenID, goidc.ScopeProfile, goidc.ScopeEmail),
		provider.WithOpenIDScopeRequired(),
		provider.WithClaims("sub", "iss", "aud", "exp", "iat", "nonce", "auth_time", "preferred_username", "nickname", "name", "email", "email_verified"),
		// ExternalSubject has already assigned the persistent identifier in the application's namespace.
		provider.WithSubjectIdentifiers([]goidc.SubIdentifierType{goidc.SubIdentifierPublic, goidc.SubIdentifierPairwise},
			provider.WithPairwiseSubjectFunc(func(_ context.Context, subject string, _ *goidc.Client) string { return subject })),
		provider.WithDCR(repo,
			provider.WithDCREndpoint("/oidc/register"),
			provider.WithDCRInitialTokenValidator(func(context.Context, string) error { return errManaged })),
		provider.WithAuthCodeGrant(
			provider.AuthCodeGrantConfig{Manager: repo, ResponseTypes: []goidc.ResponseType{goidc.ResponseTypeCode}},
			provider.WithAuthCodeLifetime(90),
			provider.WithPKCE([]goidc.CodeChallengeMethod{goidc.CodeChallengeMethodSHA256}),
			provider.WithAuthPolicies(external, policy)),
		provider.WithAuthorizeEndpoint(authorizePath),
		provider.WithTokenEndpoint(tokenPath),
		provider.WithJWKSEndpoint("/oidc/jwks"),
		provider.WithUserInfoEndpoint("/oidc/userinfo"),
		provider.WithTokenIntrospectionEndpoint("/oidc/introspect"),
		provider.WithTokenIntrospection(func(_ context.Context, c *goidc.Client, token goidc.TokenInfo) bool {
			return isExternalClient(c.ID) && !c.IsPublic() && c.ID == token.ClientID
		}),
		provider.WithTokenRevocation(func(_ context.Context, c *goidc.Client) bool { return isExternalClient(c.ID) },
			provider.WithTokenRevocationEndpoint("/oidc/revoke"), provider.WithTokenRevocationRevokeGrantOnAccessToken()),
		provider.WithIDTokenClaims(idTokenClaims),
		provider.WithUserInfoClaims(externalProfileClaims))
	if err != nil {
		return nil, err
	}
	svc.provider = op.Handler()
	svc.client = &http.Client{Timeout: 10 * time.Second, Transport: localTokenEndpoint{issuer + tokenPath, svc.provider}}
	return svc, nil
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("/.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("/.well-known/oauth-authorization-server", s.discovery)
	mux.Handle("/oidc/", s.provider)
	for _, path := range []string{tokenPath, "/oidc/userinfo", "/oidc/jwks", "/oidc/revoke", "/oidc/introspect"} {
		mux.HandleFunc(path, s.protocolEndpoint)
	}
	s.registerExternalInteractions(mux)
	// Only the management console can modify client registrations.
	denyRegistration := func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, errManaged.Error(), http.StatusForbidden)
	}
	mux.HandleFunc("/oidc/register", denyRegistration)
	mux.HandleFunc("/oidc/register/", denyRegistration)
	mux.HandleFunc(accountStatusPath, accountStatus(s.db, s.issuer))
	mux.HandleFunc(authorizePath, s.authorize)
}

// Both transports enter the same policy and can resume after the gateway login
// or consent form using the canonical authorization URL.
func (s *Service) authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaType != "application/x-www-form-urlencoded" {
			http.Error(w, "form-encoded parameters required", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid authorization parameters", http.StatusBadRequest)
			return
		}
		for key, values := range r.Form {
			if key != "resource" && len(values) > 1 {
				http.Error(w, "duplicate authorization parameter", http.StatusBadRequest)
				return
			}
		}
		r = r.Clone(r.Context())
		r.Method = http.MethodGet
		r.URL.RawQuery = r.Form.Encode()
		r.RequestURI = r.URL.RequestURI()
		r.Body, r.ContentLength = http.NoBody, 0
		r.PostForm, r.Form = nil, nil
		r.Header.Del("Content-Type")
		r.Header.Del("Content-Length")
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.provider.ServeHTTP(w, r)
}

func (s *Service) protocolEndpoint(w http.ResponseWriter, r *http.Request) {
	// Browser-based clients use PKCE and bearer tokens on these endpoints. The
	// browser must not include the control-plane session in a cross-origin fetch.
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path == "/oidc/introspect" {
		caller, _, _ := r.BasicAuth()
		r = r.WithContext(context.WithValue(r.Context(), introspectingClient{}, caller))
	}
	if r.URL.Path == tokenPath && r.Method == http.MethodPost {
		if scope := r.PostFormValue("scope"); scope != "" {
			r = r.WithContext(context.WithValue(r.Context(), tokenRequestScope{}, scope))
		}
	}
	s.provider.ServeHTTP(w, r)
}

// The library's database-backed client resolver is enabled through its DCR option.
// Publish the endpoints that are actually exposed by our mux.
func (s *Service) discovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	request := r.Clone(r.Context())
	request.Method = http.MethodGet
	request.URL.Path = "/.well-known/openid-configuration"
	rec := httptest.NewRecorder()
	s.provider.ServeHTTP(rec, request)
	var doc map[string]any
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil {
		http.Error(w, "provider metadata unavailable", http.StatusInternalServerError)
		return
	}
	delete(doc, "registration_endpoint")
	doc["end_session_endpoint"] = s.issuer + "/oidc/logout"
	doc["introspection_endpoint_auth_methods_supported"] = []string{"client_secret_basic"}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(doc)
	}
}

// The RP uses a standard OAuth2 HTTP client for code exchange. Its only destination is
// the local OP token endpoint; public DNS is unnecessary for this back-channel call.
type localTokenEndpoint struct {
	url     string
	handler http.Handler
}

func (t localTokenEndpoint) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != "POST" || req.URL.String() != t.url {
		return nil, errors.New("unexpected OIDC back-channel destination")
	}
	r := req.Clone(req.Context())
	r.RequestURI = r.URL.RequestURI()
	defer r.Body.Close()
	recorder := httptest.NewRecorder()
	t.handler.ServeHTTP(recorder, r)
	return recorder.Result(), nil
}
