package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luikyv/go-oidc/pkg/goidc"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

func externalProfileClaims(_ context.Context, g *goidc.Grant) map[string]any {
	claims := map[string]any{}
	u, ok := g.Store["profile"].(store.User)
	if !isExternalClient(g.ClientID) || !ok {
		return claims
	}
	scopes := strings.Fields(g.Scopes)
	if slices.Contains(scopes, "profile") {
		claims["preferred_username"] = u.Username
		if u.Nickname != "" {
			claims["nickname"] = u.Nickname
			claims["name"] = u.Nickname
		}
	}
	if u.PrimaryEmail != "" && slices.Contains(scopes, "email") {
		claims["email"] = u.PrimaryEmail
		claims["email_verified"] = false
	}
	return claims
}

func idTokenClaims(ctx context.Context, g *goidc.Grant) map[string]any {
	if !isExternalClient(g.ClientID) {
		return map[string]any{"sid": g.Store["sid"]}
	}
	claims := externalProfileClaims(ctx, g)
	if g.AuthParams.MaxAuthnAgeSecs != nil {
		claims["auth_time"] = g.Store["auth_time"]
	}
	return claims
}

func (s *Service) externalAccountPolicy(w http.ResponseWriter, r *http.Request, session *goidc.AuthnSession, c *goidc.Client) (status goidc.Status, outcome error) {
	ctx := r.Context()
	q := r.URL.Query()
	for _, key := range []string{"client_id", "redirect_uri", "scope", "prompt", "max_age", "response_type", "response_mode", "state", "nonce", "code_challenge", "code_challenge_method"} {
		if len(q[key]) > 1 {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInvalidRequest, "duplicate authorization parameter")
		}
	}
	if session.CodeChallenge != "" || session.CodeChallengeMethod != "" {
		challenge, err := base64.RawURLEncoding.Strict().DecodeString(session.CodeChallenge)
		if session.CodeChallengeMethod != goidc.CodeChallengeMethodSHA256 || err != nil || len(challenge) != sha256.Size {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInvalidRequest, "S256 code challenge required")
		}
	}
	prompts := strings.Fields(string(session.Prompt))
	silent := slices.Contains(prompts, "none")
	if silent && len(prompts) != 1 {
		return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInvalidRequest, "invalid prompt")
	}
	for _, p := range prompts {
		if p != "none" && p != "login" && p != "select_account" && p != "consent" {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInvalidRequest, "unsupported prompt")
		}
	}
	if q.Has("max_age") && (session.MaxAuthnAgeSecs == nil || *session.MaxAuthnAgeSecs < 0) {
		return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInvalidRequest, "invalid max_age")
	}
	user, sid, err := s.db.ControlSession(ctx, r)
	appID, _ := c.CustomAttributes["app_id"].(int64)
	reason := ""
	defer func() {
		if status == goidc.StatusPending {
			return
		}
		event := audit.Event{Kind: "external_authorization", Method: "oidc_provider", Result: "success", Reason: "authorized",
			ActorID: user.ID, Username: user.Username, TargetID: appID, TargetName: c.Name}
		if status == goidc.StatusFailure {
			event.Result = "failure"
			event.Reason = reason
			if reason == "" {
				event.Reason = "internal_error"
				var protocolErr goidc.Error
				if errors.As(outcome, &protocolErr) {
					event.Reason = string(protocolErr.Code)
				}
			}
		}
		audit.Write(s.db.DB, r, event)
	}()
	var authTime time.Time
	if err == nil {
		err = s.db.DB.QueryRowContext(ctx, "SELECT authenticated_at FROM control_sessions WHERE id=$1 AND expires_at>now()", sid).Scan(&authTime)
	}
	anonymous := errors.Is(err, sql.ErrNoRows)
	if err != nil && !anonymous {
		return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInternalError, "account service unavailable")
	}
	force := slices.Contains(prompts, "login") || slices.Contains(prompts, "select_account")
	if age := session.MaxAuthnAgeSecs; age != nil {
		force = force || *age == 0 || time.Now().Unix()-authTime.Unix() > int64(*age)
	}
	flow := reauthCookie(r)
	if anonymous || (force && !s.reauthenticated(r, flow.Name, sid, authTime)) {
		if silent {
			return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeLoginRequired, "login required")
		}
		params := url.Values{"continue": {r.URL.RequestURI()}}
		if force {
			data := strconv.FormatInt(time.Now().Unix(), 10) + "." + digest(sid)
			flow.Value = data + "." + s.reauthMAC(flow.Name, data)
			flow.MaxAge = 600
			http.SetCookie(w, flow)
			params.Set("reauth", "1")
		}
		http.Redirect(w, r, s.issuer+"/login?"+params.Encode(), http.StatusSeeOther)
		return goidc.StatusPending, nil
	}
	sub, err := s.db.ExternalSubject(ctx, c.ID, user.ID)
	if errors.Is(err, sql.ErrNoRows) {
		reason = "app_access_denied"
		return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeAccessDenied, "application access denied")
	}
	if err != nil {
		return goidc.StatusFailure, goidc.NewError(goidc.ErrorCodeInternalError, "access policy unavailable")
	}
	scopes := strings.Fields(session.Scopes)
	policy, _ := c.CustomAttributes["consent_policy"].(string)
	done, err := s.externalConsent(w, r, c.ID, user, sid, scopes, policy, string(session.Prompt))
	if err != nil {
		var protocolErr goidc.Error
		if errors.As(err, &protocolErr) && protocolErr.Code == goidc.ErrorCodeAccessDenied {
			reason = "consent_denied"
		}
		return goidc.StatusFailure, err
	}
	if !done {
		return goidc.StatusPending, nil
	}
	if _, err := r.Cookie(flow.Name); err == nil {
		flow.MaxAge = -1
		http.SetCookie(w, flow)
	}
	session.Subject = sub
	session.GrantedScopes = session.Scopes
	if slices.Contains(scopes, "profile") {
		session.Username = user.Username
	}
	session.Store = map[string]any{"sid": sid, "auth_time": authTime.Unix()}
	return goidc.StatusSuccess, nil
}

// The browser keeps a signed record of the session that must be replaced.
// Separate names allow concurrent login flows and preserve the proof through consent.
func reauthCookie(r *http.Request) *http.Cookie {
	q := r.URL.Query()
	q.Del("hg_consent_ticket")
	return &http.Cookie{Name: "gw_reauth_" + digest(q.Encode())[:24], Path: authorizePath,
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode}
}

func (s *Service) reauthMAC(name, payload string) string {
	h := hmac.New(sha256.New, s.formKey)
	h.Write([]byte(name + "\x00" + payload))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (s *Service) reauthenticated(r *http.Request, name, sid string, authTime time.Time) bool {
	cookie, err := r.Cookie(name)
	if err != nil {
		return false
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 3 || parts[1] == digest(sid) || !hmac.Equal([]byte(parts[2]), []byte(s.reauthMAC(name, parts[0]+"."+parts[1]))) {
		return false
	}
	started, err := strconv.ParseInt(parts[0], 10, 64)
	return err == nil && started >= time.Now().Unix()-600 && authTime.Unix() >= started
}
