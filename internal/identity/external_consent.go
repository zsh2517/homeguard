package identity

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/luikyv/go-oidc/pkg/goidc"
	"homelab-gateway/internal/console"
	"homelab-gateway/internal/store"
)

const consentPath = "/oidc/consent"
const consentTicket = "hg_consent_ticket"

var interactionRenderer = sync.OnceValues(console.NewRenderer)

func renderInteraction(w http.ResponseWriter, values map[string]any) {
	renderer, err := interactionRenderer()
	if err == nil {
		err = renderer.Render(w, http.StatusOK, "oidc-interaction.html", values)
	}
	if err != nil {
		http.Error(w, "暂时无法显示确认页面", http.StatusInternalServerError)
	}
}

func (s *Service) registerExternalInteractions(mux *http.ServeMux) {
	mux.HandleFunc("POST "+consentPath, s.decideConsent)
	mux.HandleFunc("GET "+endSessionPath, s.endSession)
	mux.HandleFunc("POST "+endSessionPath, s.endSession)
}

func (s *Service) externalConsent(w http.ResponseWriter, r *http.Request, clientID string, user store.User, sid string, scopes []string, policy, prompt string) (bool, error) {
	ctx := r.Context()
	query := r.URL.Query()
	ticket := query.Get(consentTicket)
	query.Del(consentTicket)
	request := query.Encode()
	unavailable := goidc.NewError(goidc.ErrorCodeInternalError, "consent service unavailable")
	if ticket != "" {
		// The browser receives this second ticket only after it submits a decision.
		var decision string
		err := s.db.DB.QueryRowContext(ctx, `DELETE FROM external_consent_requests
			WHERE token_hash=$1 AND session_id=$2 AND client_id=$3 AND authorize_query=$4
			AND expires_at>now() AND decision IS NOT NULL RETURNING decision`, digest(ticket), sid, clientID, request).Scan(&decision)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return false, goidc.NewError(goidc.ErrorCodeInvalidRequest, "consent request expired or changed")
		case err != nil:
			return false, unavailable
		case decision == "deny":
			return false, goidc.NewError(goidc.ErrorCodeAccessDenied, "the user denied consent")
		}
		if policy == "first" {
			if err := s.db.SaveExternalConsent(ctx, clientID, user.ID, scopes); err != nil {
				return false, unavailable
			}
		}
		return true, nil
	}
	prompts := strings.Fields(prompt)
	if !slices.Contains(prompts, "consent") {
		switch policy {
		case "never":
			return true, nil
		case "first":
			covered, err := s.db.ExternalConsentCovers(ctx, clientID, user.ID, scopes)
			if err != nil {
				return false, unavailable
			}
			if covered {
				return true, nil
			}
		}
	}
	if slices.Contains(prompts, "none") {
		return false, goidc.NewError("consent_required", "user consent is required")
	}
	app, err := s.db.ExternalApp(ctx, clientID)
	if err != nil {
		return false, unavailable
	}
	ticket = randomValue()
	_, err = s.db.DB.ExecContext(ctx, `WITH expired AS (DELETE FROM external_consent_requests WHERE expires_at<=now())
		INSERT INTO external_consent_requests (token_hash,session_id,client_id,authorize_query) VALUES ($1,$2,$3,$4)`, digest(ticket), sid, clientID, request)
	if err != nil {
		return false, unavailable
	}
	permissions := []string{"识别此应用中的账户（sub）"}
	if slices.Contains(scopes, "profile") {
		permissions = append(permissions, "读取你的用户名和昵称")
	}
	if slices.Contains(scopes, "email") {
		permissions = append(permissions, "读取你的主邮箱和邮箱验证状态")
	}
	renderInteraction(w, map[string]any{"title": "授权外部应用", "app": app.Name, "username": user.Username,
		"permissions": permissions, "action": consentPath, "ticket": ticket})
	return false, nil
}

func (s *Service) decideConsent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "无效表单", http.StatusBadRequest)
		return
	}
	ticket, decision := r.PostForm.Get("ticket"), r.PostForm.Get("decision")
	if len(ticket) != 43 || (decision != "allow" && decision != "deny") {
		http.Error(w, "无效的授权请求", http.StatusBadRequest)
		return
	}
	_, sid, err := s.db.ControlSession(r.Context(), r)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "登录已失效，请返回应用重新登录。", http.StatusUnauthorized)
		return
	}
	var raw string
	next := randomValue()
	if err == nil {
		err = s.db.DB.QueryRowContext(r.Context(), `UPDATE external_consent_requests SET decision=$1, token_hash=$2
			WHERE session_id=$3 AND token_hash=$4 AND expires_at>now() AND decision IS NULL RETURNING authorize_query`,
			decision, digest(next), sid, digest(ticket)).Scan(&raw)
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "授权请求已使用或已失效，请返回应用重试。", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "暂时无法处理授权", http.StatusServiceUnavailable)
		return
	}
	query, _ := url.ParseQuery(raw) // Written by url.Values.Encode after protocol validation.
	query.Set(consentTicket, next)
	http.Redirect(w, r, authorizePath+"?"+query.Encode(), http.StatusSeeOther)
}
