package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/luikyv/go-oidc/pkg/goidc"
	"homelab-gateway/internal/store"
)

type probeDirectory struct {
	site              store.Site
	loggedIn, allowed bool
	sessionReads      int
}

func (d *probeDirectory) SiteByID(context.Context, int64) (store.Site, error) { return d.site, nil }
func (d *probeDirectory) ControlSession(context.Context, *http.Request) (store.User, string, error) {
	d.sessionReads++
	if !d.loggedIn {
		return store.User{}, "", sql.ErrNoRows
	}
	return store.User{ID: 11, Username: "private-username"}, "private-session", nil
}
func (d *probeDirectory) CanAccess(context.Context, int64, int64) (bool, error) {
	return d.allowed, nil
}

func TestAccountStatusOriginAndPrivacy(t *testing.T) {
	const alias = "http://alias.test:8871"
	const tlsAlias = "https://private.test"
	const op = "http://auth.test:8000"
	d := &probeDirectory{site: store.Site{Enabled: true, UserAuth: true, PublicURL: "http://main.test:80", Aliases: []string{alias, tlsAlias + ":443"}}}
	handler := accountStatus(d, op)
	query := func(origin, fetch string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", op+accountStatusPath+"?site_id=1", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", fetch)
		rec := httptest.NewRecorder()
		handler(rec, r)
		return rec
	}
	for _, bad := range []string{"", "null", "https://alias.test:8871", "http://alias.test", alias + "/path", alias + ":80", "http://not-alias.test:8871", "http://private.test:443", tlsAlias + ":80"} {
		if res := query(bad, "cross-site"); res.Code != 403 || res.Header().Get("Access-Control-Allow-Origin") != "" || d.sessionReads != 0 {
			t.Fatalf("unregistered origin %q could probe accounts", bad)
		}
	}
	for _, tc := range []struct {
		origin, fetch, want    string
		logged, allowed, retry bool
	}{
		{"http://main.test", "same-site", "anonymous", false, false, false},
		{alias, "cross-site", "anonymous", false, false, true},
		{alias, "cross-site", "denied", true, false, false},
		{alias, "cross-site", "available", true, true, false},
		{tlsAlias, "cross-site", "available", true, true, false},
	} {
		d.loggedIn, d.allowed = tc.logged, tc.allowed
		res := query(tc.origin, tc.fetch)
		h := res.Header()
		if res.Code != 200 || h.Get("Access-Control-Allow-Origin") != tc.origin || h.Get("Access-Control-Allow-Credentials") != "true" || h.Get("Cache-Control") != "no-store" || !slices.Contains(h.Values("Vary"), "Origin") {
			t.Fatalf("bad probe headers: %v", h)
		}
		var data struct {
			Status string `json:"status"`
			Retry  bool   `json:"top_level_retry"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &data); err != nil || data.Status != tc.want || data.Retry != tc.retry || strings.Contains(res.Body.String(), "private-") {
			t.Fatalf("unexpected probe body: %s", res.Body.String())
		}
	}
	if retryAtTopLevel("", "http://auth.test:9000", op) {
		t.Fatal("different port on same hostname should already have its Lax cookie")
	}
}

func TestAccountPolicyRespectsSilentAuthorization(t *testing.T) {
	const issuer = "http://issuer.test"
	for _, tc := range []struct {
		prompt          string
		logged, allowed bool
		status          goidc.Status
		code            goidc.ErrorCode
	}{
		{"none", false, false, goidc.StatusFailure, goidc.ErrorCodeLoginRequired},
		{"none", true, false, goidc.StatusFailure, goidc.ErrorCodeAccessDenied},
		{"none", true, true, goidc.StatusSuccess, ""},
		{"login none", false, false, goidc.StatusFailure, goidc.ErrorCodeInvalidRequest},
		{"", false, false, goidc.StatusPending, ""},
	} {
		db := &probeDirectory{loggedIn: tc.logged, allowed: tc.allowed}
		auth := accountPolicy(db, issuer)
		req := httptest.NewRequest("GET", issuer+authorizePath+"?prompt="+url.QueryEscape(tc.prompt), nil)
		session := &goidc.AuthnSession{AuthorizationParameters: goidc.AuthorizationParameters{Prompt: goidc.PromptType(tc.prompt)}}
		w := httptest.NewRecorder()
		status, err := auth(w, req, session, &goidc.Client{ID: "1"})
		if status != tc.status {
			t.Fatalf("prompt=%q: status %v want %v", tc.prompt, status, tc.status)
		}
		if tc.code != "" {
			var oe goidc.Error
			if !errors.As(err, &oe) || oe.Code != tc.code {
				t.Fatalf("prompt=%q: %v", tc.prompt, err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if status == goidc.StatusPending {
			if w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), issuer+"/login?continue=") {
				t.Fatal("missing interactive continuation")
			}
		} else if w.Header().Get("Location") != "" || w.Body.Len() != 0 {
			t.Fatal("policy wrote a UI response during non-interactive authorization")
		}
		if status == goidc.StatusSuccess && (session.Subject != "11" || session.Store["sid"] != "private-session") {
			t.Fatal("invalid completed session")
		}
	}
}
