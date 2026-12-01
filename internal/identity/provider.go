package identity

import (
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/luikyv/go-oidc/pkg/goidc"
	"github.com/luikyv/go-oidc/pkg/provider"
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
	policy := goidc.NewPolicy("gateway", func(*http.Request, *goidc.AuthnSession, *goidc.Client) bool { return true },
		func(_ http.ResponseWriter, r *http.Request, as *goidc.AuthnSession, _ *goidc.Client) (goidc.Status, error) {
			login, ok := r.Context().Value(loginKey{}).(controlLogin)
			if !ok {
				return goidc.StatusFailure, errors.New("control session required")
			}
			as.Subject = strconv.FormatInt(login.user.ID, 10)
			as.Username = login.user.Username
			as.GrantedScopes = "openid"
			as.Store = map[string]any{"sid": login.id}
			return goidc.StatusSuccess, nil
		})
	config := provider.Config{
		Issuer: issuer, Manager: repo,
		JWKS:        func(context.Context) (goidc.JSONWebKeySet, error) { return keys, nil },
		IDTokenAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgRS256},
	}
	op, err := provider.New(config,
		provider.WithNoneAuthn(),
		provider.WithDCR(repo,
			provider.WithDCREndpoint("/oidc/register"),
			provider.WithDCRInitialTokenValidator(func(context.Context, string) error { return errManaged })),
		provider.WithAuthCodeGrant(
			provider.AuthCodeGrantConfig{Manager: repo, ResponseTypes: []goidc.ResponseType{goidc.ResponseTypeCode}},
			provider.WithAuthCodeLifetime(90),
			provider.WithPKCE([]goidc.CodeChallengeMethod{goidc.CodeChallengeMethodSHA256}, provider.WithPKCERequired()),
			provider.WithAuthPolicies(policy)),
		provider.WithAuthorizeEndpoint(authorizePath),
		provider.WithTokenEndpoint(tokenPath),
		provider.WithJWKSEndpoint("/oidc/jwks"),
		provider.WithUserInfoEndpoint("/oidc/userinfo"),
		provider.WithIDTokenClaims(func(_ context.Context, g *goidc.Grant) map[string]any {
			return map[string]any{"sid": g.Store["sid"]}
		}))
	if err != nil {
		return nil, err
	}
	svc := &Service{formKey: []byte(randomValue()), db: repo, issuer: issuer, provider: op.Handler(), publicKeys: &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}}
	svc.client = &http.Client{Timeout: 10 * time.Second, Transport: localTokenEndpoint{issuer + tokenPath, svc.provider}}
	return svc, nil
}

type loginKey struct{}
type controlLogin struct {
	user store.User
	id   string
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.Handle("/.well-known/openid-configuration", s.provider)
	mux.Handle("/oidc/", s.provider)
	// Site management is the sole writer of registered clients.
	denyRegistration := func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, errManaged.Error(), http.StatusForbidden)
	}
	mux.HandleFunc("/oidc/register", denyRegistration)
	mux.HandleFunc("/oidc/register/", denyRegistration)
	mux.HandleFunc(authorizePath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "GET required", 405)
			return
		}
		user, id, err := s.db.ControlSession(r.Context(), r)
		if errors.Is(err, sql.ErrNoRows) {
			http.Redirect(w, r, s.issuer+"/login?"+url.Values{"continue": {r.URL.RequestURI()}}.Encode(), http.StatusSeeOther)
			return
		}
		if err != nil {
			unavailable(w, err)
			return
		}
		ctx := context.WithValue(r.Context(), loginKey{}, controlLogin{user, id})
		s.provider.ServeHTTP(w, r.WithContext(ctx))
	})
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
