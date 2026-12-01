package identity

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"homelab-gateway/internal/store"
)

const sessionCookie = "hg_session"

func randomValue() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func cookie(w http.ResponseWriter, name, value, path string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, MaxAge: age, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
func unavailable(w http.ResponseWriter, err error) {
	log.Printf("gateway identity unavailable: %v", err)
	http.Error(w, "identity service unavailable", http.StatusServiceUnavailable)
}
func (s *Service) oauth(site store.Site) oauth2.Config {
	return oauth2.Config{ClientID: strconv.FormatInt(site.ID, 10), RedirectURL: site.PublicURL + CallbackPath,
		Endpoint: oauth2.Endpoint{AuthURL: s.issuer + authorizePath, TokenURL: s.issuer + tokenPath, AuthStyle: oauth2.AuthStyleInParams},
		Scopes:   []string{oidc.ScopeOpenID}}
}

// Allow handles the RP callback and all admission decisions before the reverse proxy.
func (s *Service) Allow(w http.ResponseWriter, r *http.Request, site store.Site) bool {
	if !site.Enabled {
		http.NotFound(w, r)
		return false
	}
	if r.URL.Path == CallbackPath {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		s.callback(w, r, site)
		return false
	}
	if site.Policy == "public" {
		return true
	}
	w.Header().Set("Cache-Control", "private, no-store")
	if c, err := r.Cookie(sessionCookie); err == nil && len(c.Value) == 43 {
		var allowed bool
		err = s.db.DB.QueryRowContext(r.Context(), `SELECT
            (s.policy IN ('public','authenticated') OR EXISTS (SELECT FROM site_grants a WHERE a.site_id=s.id AND a.user_id=u.id))
            FROM site_sessions ss JOIN control_sessions cs ON cs.id=ss.control_id
            JOIN users u ON u.id=cs.user_id JOIN sites s ON s.id=ss.site_id
            WHERE ss.id=$1 AND s.id=$2 AND ss.expires_at>now() AND cs.expires_at>now() AND u.enabled AND s.enabled`, digest(c.Value), site.ID).Scan(&allowed)
		if err == nil {
			if !allowed {
				http.Error(w, "access denied", http.StatusForbidden)
			}
			return allowed
		}
		if !errors.Is(err, sql.ErrNoRows) {
			unavailable(w, err)
			return false
		}
		cookie(w, sessionCookie, "", "/", -1)
	}
	// A redirected browser request can only safely resume a GET. Never replay a body.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "visit this site in a browser to sign in", http.StatusUnauthorized)
		return false
	}
	s.begin(w, r, site)
	return false
}

func (s *Service) begin(w http.ResponseWriter, r *http.Request, site store.Site) {
	path := r.URL.RequestURI()
	origin, _ := url.Parse(site.PublicURL)
	if !strings.EqualFold(origin.Host, r.Host) {
		http.Redirect(w, r, site.PublicURL+path, http.StatusSeeOther)
		return
	}
	state, nonce, browser := randomValue(), randomValue(), randomValue()
	verifier := oauth2.GenerateVerifier()
	// Expiry indexes keep cleanup independent of active sessions.
	_, err := s.db.DB.ExecContext(r.Context(), `WITH old_requests AS (DELETE FROM oidc_requests WHERE expires_at <= now()),
        old_grants AS (DELETE FROM oidc_grants WHERE expires_at <= now()), old_sessions AS (DELETE FROM site_sessions WHERE expires_at<=now())
        INSERT INTO oidc_requests(state_hash,browser_hash,site_id,nonce,verifier,return_path)
        VALUES($1,$2,$3,$4,$5,$6)`, digest(state), digest(browser), site.ID, nonce, verifier, path)
	if err != nil {
		unavailable(w, err)
		return
	}
	cookie(w, "hg_flow_"+state, browser, CallbackPath, 300)
	cfg := s.oauth(site)
	http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request, site store.Site) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "GET required", 405)
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	if len(state) != 43 {
		http.Error(w, "invalid login state", 400)
		return
	}
	flow := "hg_flow_" + state
	browser, err := r.Cookie(flow)
	if err != nil {
		http.Error(w, "login state has expired", 400)
		return
	}
	var nonce, verifier, path string
	err = s.db.DB.QueryRowContext(r.Context(), `DELETE FROM oidc_requests
        WHERE state_hash=$1 AND browser_hash=$2 AND site_id=$3 AND expires_at>now()
        RETURNING nonce,verifier,return_path`, digest(state), digest(browser.Value), site.ID).Scan(&nonce, &verifier, &path)
	cookie(w, flow, "", CallbackPath, -1)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "invalid or expired login state", 400)
		return
	}
	if err != nil {
		unavailable(w, err)
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		http.Error(w, "authorization failed", http.StatusForbidden)
		return
	}

	cfg := s.oauth(site)
	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, s.client)
	token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		var oauthErr *oauth2.RetrieveError
		if errors.As(err, &oauthErr) && oauthErr.Response != nil && oauthErr.Response.StatusCode >= 500 {
			http.Error(w, "identity service unavailable", 503)
			return
		}
		http.Error(w, "invalid authorization code", 400)
		return
	}
	raw, _ := token.Extra("id_token").(string)
	verifierID := oidc.NewVerifier(s.issuer, s.publicKeys, &oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: []string{oidc.RS256}})
	id, err := verifierID.Verify(ctx, raw)
	if err != nil || id.Nonce != nonce {
		http.Error(w, "invalid identity token", 400)
		return
	}
	var claims struct {
		SID string `json:"sid"`
	}
	userID, err := strconv.ParseInt(id.Subject, 10, 64)
	if err != nil || id.Claims(&claims) != nil || claims.SID == "" {
		http.Error(w, "invalid identity claims", 400)
		return
	}
	session := randomValue()
	res, err := s.db.DB.ExecContext(ctx, `INSERT INTO site_sessions(id,site_id,control_id,expires_at)
        SELECT $1,s.id,c.id,c.expires_at FROM sites s, control_sessions c JOIN users u ON u.id=c.user_id
        WHERE s.id=$2 AND c.id=$3 AND u.id=$4 AND u.enabled AND s.enabled AND c.expires_at>now()
        AND (s.policy IN ('public','authenticated') OR EXISTS (SELECT FROM site_grants a WHERE a.site_id=s.id AND a.user_id=u.id))`,
		digest(session), site.ID, claims.SID, userID)
	if err != nil {
		unavailable(w, err)
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		http.Error(w, "access denied", 403)
		return
	}
	cookie(w, sessionCookie, session, "/", int(store.SessionLifetime.Seconds()))
	// Always anchor the stored request path to the registered site's origin.
	http.Redirect(w, r, site.PublicURL+path, http.StatusSeeOther)
}
