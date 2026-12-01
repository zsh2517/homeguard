package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/luikyv/go-oidc/pkg/goidc"
	"homelab-gateway/internal/store"
)

const accountStatusPath = "/oidc/account-status"

type accountDirectory interface {
	ControlSession(context.Context, *http.Request) (store.User, string, error)
	SiteByID(context.Context, int64) (store.Site, error)
	CanAccess(context.Context, int64, int64) (bool, error)
}

// go-oidc runs this policy after validating the client, exact redirect URI,
// response type and PKCE. It also writes the protocol response and original state.
func accountPolicy(db accountDirectory, issuer string) goidc.AuthnFunc {
	return func(w http.ResponseWriter, r *http.Request, session *goidc.AuthnSession, client *goidc.Client) (goidc.Status, error) {
		prompts := strings.Fields(string(session.Prompt))
		silent := slices.Contains(prompts, string(goidc.PromptTypeNone))
		if len(r.URL.Query()["prompt"]) > 1 || (silent && len(prompts) != 1) {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInvalidRequest, "invalid prompt")
		}
		user, sid, err := db.ControlSession(r.Context(), r)
		if errors.Is(err, sql.ErrNoRows) {
			if silent {
				return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeLoginRequired, "login required")
			}
			next := url.Values{"continue": {r.URL.RequestURI()}}
			http.Redirect(w, r, issuer+"/login?"+next.Encode(), http.StatusSeeOther)
			return goidc.StatusPending, nil
		}
		if err != nil {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInternalError, "account service unavailable")
		}
		siteID, err := strconv.ParseInt(client.ID, 10, 64)
		if err != nil {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInvalidClient, "invalid client")
		}
		allowed, err := db.CanAccess(r.Context(), siteID, user.ID)
		if err != nil {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInternalError, "access policy unavailable")
		}
		if !allowed {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeAccessDenied, "site access denied")
		}
		session.Subject = strconv.FormatInt(user.ID, 10)
		session.Username = user.Username
		session.GrantedScopes = "openid"
		session.Store = map[string]any{"sid": sid}
		return goidc.StatusSuccess, nil
	}
}

// Browsers serialize an HTTP(S) origin without its default port. All other
// port numbers, the scheme and the full hostname remain significant.
func matchesHTTPOrigin(registered, origin string) bool {
	if registered == origin {
		return true
	}
	u, err := url.Parse(registered)
	if err != nil {
		return false
	}
	var defaultPort string
	switch u.Scheme {
	case "http":
		defaultPort = "80"
	case "https":
		defaultPort = "443"
	default:
		return false
	}
	switch u.Port() {
	case defaultPort:
		return origin == strings.TrimSuffix(registered, ":"+defaultPort)
	case "":
		return origin == registered+":"+defaultPort
	}
	return false
}

func registeredOrigin(origin string, site store.Site) bool {
	return matchesHTTPOrigin(site.PublicURL, origin) || slices.ContainsFunc(site.Aliases, func(alias string) bool {
		return matchesHTTPOrigin(alias, origin)
	})
}

// Lax cookies can be withheld on a cross-site subresource request. A top-level
// GET can then see a session which this read-only probe could not observe.
func retryAtTopLevel(fetchSite, origin, issuer string) bool {
	switch fetchSite {
	case "same-origin", "same-site":
		return false
	case "cross-site":
		return true
	}
	from, errFrom := url.Parse(origin)
	to, errTo := url.Parse(issuer)
	return errFrom != nil || errTo != nil || from.Scheme != to.Scheme || !strings.EqualFold(from.Hostname(), to.Hostname())
}

func accountStatus(db accountDirectory, issuer string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		h.Add("Vary", "Sec-Fetch-Site")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodGet && r.Method != http.MethodOptions {
			h.Set("Allow", "GET, OPTIONS")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		origins := r.Header.Values("Origin")
		if len(origins) != 1 || origins[0] == "" || origins[0] == "null" {
			http.Error(w, "origin denied", http.StatusForbidden)
			return
		}
		ids := r.URL.Query()["site_id"]
		if len(ids) != 1 {
			http.Error(w, "invalid site", http.StatusBadRequest)
			return
		}
		id, err := strconv.ParseInt(ids[0], 10, 64)
		if err != nil || id <= 0 {
			http.Error(w, "invalid site", http.StatusBadRequest)
			return
		}
		site, err := db.SiteByID(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "account status unavailable", http.StatusServiceUnavailable)
			return
		}
		if !site.Enabled || !registeredOrigin(origins[0], site) {
			http.Error(w, "origin denied", http.StatusForbidden)
			return
		}
		h.Set("Access-Control-Allow-Origin", origins[0])
		h.Set("Access-Control-Allow-Credentials", "true")
		if r.Method == http.MethodOptions {
			h.Add("Vary", "Access-Control-Request-Method")
			h.Add("Vary", "Access-Control-Request-Headers")
			if r.Header.Get("Access-Control-Request-Method") != "GET" || r.Header.Get("Access-Control-Request-Headers") != "" {
				http.Error(w, "unsupported preflight", http.StatusForbidden)
				return
			}
			h.Set("Access-Control-Allow-Methods", "GET")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		response := struct {
			Status        string `json:"status"`
			TopLevelRetry *bool  `json:"top_level_retry,omitempty"`
		}{Status: "denied"}
		if site.UserAuth {
			user, _, err := db.ControlSession(r.Context(), r)
			if errors.Is(err, sql.ErrNoRows) {
				response.Status = "anonymous"
				retry := retryAtTopLevel(r.Header.Get("Sec-Fetch-Site"), origins[0], issuer)
				response.TopLevelRetry = &retry
			} else if err != nil {
				http.Error(w, "account status unavailable", http.StatusServiceUnavailable)
				return
			} else {
				allowed, err := db.CanAccess(r.Context(), id, user.ID)
				if err != nil {
					http.Error(w, "account status unavailable", http.StatusServiceUnavailable)
					return
				}
				if allowed {
					response.Status = "available"
				}
			}
		}
		h.Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}
}
