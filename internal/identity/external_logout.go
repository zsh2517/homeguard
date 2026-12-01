package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"homelab-gateway/internal/store"
)

const endSessionPath = "/oidc/logout"

type logoutRequest struct {
	ClientID string `json:"client,omitempty"`
	Redirect string `json:"redirect,omitempty"`
	State    string `json:"state,omitempty"`
	Expires  int64  `json:"exp"`
}

// The confirmation is valid only in the session that rendered it. The session
// identifier and the RP's original ID token never travel in the form.
func (s *Service) logoutMAC(sid, payload string) []byte {
	mac := hmac.New(sha256.New, s.formKey)
	mac.Write([]byte("end_session\x00" + sid + "\x00" + payload))
	return mac.Sum(nil)
}

func (s *Service) logoutTicket(sid string, req logoutRequest) string {
	req.Expires = time.Now().Add(10 * time.Minute).Unix()
	raw, _ := json.Marshal(req)
	data := base64.RawURLEncoding.EncodeToString(raw)
	return data + "." + base64.RawURLEncoding.EncodeToString(s.logoutMAC(sid, data))
}

func (s *Service) readLogoutTicket(sid, ticket string) (logoutRequest, bool) {
	var req logoutRequest
	data, sig, ok := strings.Cut(ticket, ".")
	mac, err := base64.RawURLEncoding.DecodeString(sig)
	if !ok || err != nil || !hmac.Equal(mac, s.logoutMAC(sid, data)) {
		return req, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(data)
	if err != nil || json.Unmarshal(raw, &req) != nil || req.Expires <= time.Now().Unix() {
		return req, false
	}
	return req, true
}

var errLogoutRequest = errors.New("invalid logout request")

func (s *Service) logoutClient(ctx context.Context, req logoutRequest) (string, error) {
	if req.ClientID == "" && req.Redirect == "" {
		return "", nil
	}
	app, err := s.db.ExternalApp(ctx, req.ClientID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errLogoutRequest
	}
	if err != nil {
		return "", err
	}
	if !app.Enabled || (req.Redirect != "" && !slices.Contains(app.PostLogoutRedirectURIs, req.Redirect)) {
		return "", errLogoutRequest
	}
	return app.Name, nil
}

func (s *Service) logoutParams(ctx context.Context, params url.Values) (logoutRequest, error) {
	req := logoutRequest{ClientID: params.Get("client_id"), Redirect: params.Get("post_logout_redirect_uri"), State: params.Get("state")}
	for _, key := range []string{"client_id", "post_logout_redirect_uri", "state", "id_token_hint"} {
		if len(params[key]) > 1 {
			return req, errLogoutRequest
		}
	}
	if hint := params.Get("id_token_hint"); hint != "" {
		// An expired but authentic ID token may identify the RP at logout. We
		// always ask the current browser session to confirm before ending it.
		token, err := oidc.NewVerifier(s.issuer, s.publicKeys, &oidc.Config{
			SkipClientIDCheck: true, SkipExpiryCheck: true, SupportedSigningAlgs: []string{oidc.RS256},
		}).Verify(ctx, hint)
		if err != nil || token.Subject == "" || len(token.Audience) != 1 {
			return req, errLogoutRequest
		}
		if req.ClientID != "" && req.ClientID != token.Audience[0] {
			return req, errLogoutRequest
		}
		req.ClientID = token.Audience[0]
	}
	return req, nil
}

func finishLogout(w http.ResponseWriter, r *http.Request, req logoutRequest) {
	dest := "/login"
	if req.Redirect != "" {
		u, err := url.Parse(req.Redirect)
		if err != nil {
			http.Error(w, "无效的退出回调地址", http.StatusBadRequest)
			return
		}
		if req.State != "" {
			q := u.Query()
			q.Set("state", req.State)
			u.RawQuery = q.Encode()
		}
		dest = u.String()
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (s *Service) endSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if r.Method == http.MethodHead {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "无效的退出请求", http.StatusBadRequest)
		return
	}
	user, sid, err := s.db.ControlSession(r.Context(), r)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "暂时无法读取登录状态", http.StatusServiceUnavailable)
		return
	}
	var req logoutRequest
	confirmed := r.Method == http.MethodPost && r.PostForm.Has("ticket")
	if confirmed {
		var ok bool
		req, ok = s.readLogoutTicket(sid, r.PostForm.Get("ticket"))
		if !ok || sid == "" || r.PostForm.Get("decision") != "logout" {
			http.Error(w, "退出确认已失效，请重新发起退出。", http.StatusForbidden)
			return
		}
	} else {
		req, err = s.logoutParams(r.Context(), r.Form)
		if err != nil {
			http.Error(w, "退出请求的客户端或身份令牌无效。", http.StatusBadRequest)
			return
		}
	}
	app, err := s.logoutClient(r.Context(), req)
	if errors.Is(err, errLogoutRequest) {
		http.Error(w, "应用或退出回调地址未登记。", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "暂时无法读取应用配置", http.StatusServiceUnavailable)
		return
	}
	if confirmed {
		if _, err := s.db.DB.ExecContext(r.Context(), "DELETE FROM control_sessions WHERE id=$1", sid); err != nil {
			http.Error(w, "暂时无法结束会话", http.StatusServiceUnavailable)
			return
		}
		cookie(w, s.issuer, store.ControlCookie, "", "/", -1)
	}
	if sid == "" || confirmed {
		finishLogout(w, r, req)
		return
	}
	renderInteraction(w, map[string]any{"title": "退出网关账户", "logout": true, "app": app, "username": user.Username,
		"action": endSessionPath, "ticket": s.logoutTicket(sid, req)})
}
