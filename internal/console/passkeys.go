package console

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgconn"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/turnstile"
)

//go:embed static/passkeys.js
var passkeyScript []byte

type passkeyService struct {
	c      console
	engine *webauthn.WebAuthn
	origin string
}

func (c console) registerPasskeys(mux *http.ServeMux, publicURL string) error {
	origin, err := url.Parse(publicURL)
	if err != nil {
		return err
	}
	// Browsers omit default ports from both Origin and WebAuthn client data.
	if (origin.Scheme == "http" && origin.Port() == "80") || (origin.Scheme == "https" && origin.Port() == "443") {
		origin.Host = strings.TrimSuffix(origin.Host, ":"+origin.Port())
	}
	p := passkeyService{c: c, origin: origin.Scheme + "://" + origin.Host}
	// An IP literal can serve the ordinary control plane. WebAuthn requires
	// a domain RP ID, and a browser accepts plain HTTP only on localhost.
	host := strings.ToLower(origin.Hostname())
	if net.ParseIP(host) == nil && host != "" && (origin.Scheme == "https" || host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		p.engine, err = webauthn.New(&webauthn.Config{RPID: host, RPDisplayName: "HomeGuard", RPOrigins: []string{p.origin},
			AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}})
		if err != nil {
			return err
		}
	}
	mux.HandleFunc("GET /assets/passkeys.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, passkeyScript) })
	mux.HandleFunc("POST /passkeys/login/begin", checkedForm(p.available(p.beginLogin)))
	mux.HandleFunc("POST /passkeys/login/finish", checkedForm(p.available(p.finishLogin)))
	mux.HandleFunc("POST /profile/passkeys/begin", checkedForm(p.available(c.authorized(false, p.beginRegister))))
	mux.HandleFunc("POST /profile/passkeys/finish", audit.Manage(c.store.DB, "console", "passkey.create", checkedForm(p.available(c.authorized(false, p.finishRegister)))))
	mux.HandleFunc("POST /profile/passkeys/{id}/delete", audit.Manage(c.store.DB, "console", "passkey.delete", checkedForm(c.authorized(false, p.remove))))
	return nil
}
func (p passkeyService) available(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p.engine == nil {
			http.Error(w, "Passkey 需要 HTTPS 域名或本机 localhost。", 400)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !strings.EqualFold(origin, p.origin) {
			http.Error(w, "请通过控制平面配置的地址使用 Passkey。", 403)
			return
		}
		next(w, r)
	}
}
func passkeyJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (p passkeyService) beginRegister(w http.ResponseWriter, r *http.Request, u store.User) {
	name := strings.TrimSpace(r.PostForm.Get("label"))
	mode := r.PostForm.Get("mode")
	if name == "" || utf8.RuneCountInString(name) > 80 || strings.ContainsRune(name, 0) || (mode != "named" && mode != "discoverable") {
		http.Error(w, "请输入 1 至 80 个字的名称，并选择 Passkey 类型。", 400)
		return
	}
	account, err := p.account(r.Context(), p.c.store.DB, u.ID)
	if err != nil {
		dbFailure(w, err)
		return
	}
	requirement := protocol.ResidentKeyRequirementDiscouraged
	if mode == "discoverable" {
		requirement = protocol.ResidentKeyRequirementRequired
	}
	options, session, err := p.engine.BeginRegistration(account, webauthn.WithResidentKeyRequirement(requirement),
		webauthn.WithExclusions(webauthn.Credentials(account.credentials).CredentialDescriptors()))
	if err != nil {
		http.Error(w, "无法开始注册 Passkey。", 400)
		return
	}
	p.begin(w, r, "register", options, passkeyChallenge{Session: *session, UserID: u.ID, Label: name, Discoverable: mode == "discoverable"})
}
func (p passkeyService) finishRegister(w http.ResponseWriter, r *http.Request, u store.User) {
	state, ok := p.consume(w, r, "register")
	if !ok {
		return
	}
	if state.UserID != u.ID {
		http.Error(w, "账户已切换，请重新添加 Passkey。", 403)
		return
	}
	response, err := protocol.ParseCredentialCreationResponseBytes([]byte(r.PostForm.Get("credential")))
	if err != nil {
		http.Error(w, "Passkey 注册响应无效。", 400)
		return
	}
	tx, err := p.c.store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		dbFailure(w, err)
		return
	}
	defer tx.Rollback()
	account, err := p.account(r.Context(), tx, u.ID)
	if err == nil {
		err = store.ConfirmControlSession(r.Context(), tx, u.ID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "登录状态已失效，请重新登录后再添加 Passkey。", http.StatusUnauthorized)
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	key, err := p.engine.CreateCredential(account, state.Session, response)
	if err != nil {
		http.Error(w, "无法验证 Passkey 注册响应。", 400)
		return
	}
	data, err := json.Marshal(key)
	var id int64
	if err == nil {
		err = tx.QueryRowContext(r.Context(), `INSERT INTO passkeys(user_id,rp_id,credential_id,credential,label,discoverable)
		VALUES($1,$2,$3,$4,$5,$6) RETURNING id`, u.ID, p.engine.Config.RPID, key.ID, data, state.Label, state.Discoverable).Scan(&id)
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		http.Error(w, "这个 Passkey 已经注册。", 409)
		return
	}
	if err == nil {
		err = audit.CommitManagement(r.Context(), tx, id, 0, state.Label)
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	passkeyJSON(w, map[string]string{"redirect": "/profile?added=1#passkeys"})
}
func (p passkeyService) remove(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	tx, err := p.c.store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		dbFailure(w, err)
		return
	}
	defer tx.Rollback()
	var label string
	if _, err = tx.ExecContext(r.Context(), "SELECT id FROM users WHERE id=$1 FOR SHARE", u.ID); err == nil {
		err = store.ConfirmControlSession(r.Context(), tx, u.ID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "登录状态已失效，请重新登录后再移除 Passkey。", http.StatusUnauthorized)
		return
	}
	if err == nil {
		err = tx.QueryRowContext(r.Context(), `UPDATE passkeys SET deleted_at=now() WHERE id=$1 AND user_id=$2 AND deleted_at IS NULL RETURNING label`, id, u.ID).Scan(&label)
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err == nil {
		err = audit.CommitManagement(r.Context(), tx, id, 0, label)
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	http.Redirect(w, r, "/profile#passkeys", 303)
}

func (p passkeyService) beginLogin(w http.ResponseWriter, r *http.Request) {
	mode := r.PostForm.Get("mode")
	destination, ok := continuation(r.PostForm.Get("continue"))
	if !ok || (mode != "discoverable" && mode != "named") {
		http.Error(w, "登录方式或返回地址无效。", 400)
		return
	}
	if destination == "" {
		destination = "/"
	}
	if !p.c.checkCaptcha(w, r, turnstile.Login, "passkey", r.PostForm.Get("username")) {
		return
	}
	state := passkeyChallenge{Continue: destination, Discoverable: mode == "discoverable"}
	var options *protocol.CredentialAssertion
	var session *webauthn.SessionData
	var err error
	if state.Discoverable {
		options, session, err = p.engine.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	} else {
		state.Username = strings.TrimSpace(r.PostForm.Get("username"))
		if !store.ValidUser(store.User{Username: state.Username, Role: "user"}) {
			http.Error(w, "请输入有效的用户名。", 400)
			return
		}
		err = p.c.store.DB.QueryRowContext(r.Context(), `SELECT id FROM users WHERE username=$1 AND enabled AND deleted_at IS NULL`, state.Username).Scan(&state.UserID)
		var user passkeyUser
		if err == nil {
			user, err = p.account(r.Context(), p.c.store.DB, state.UserID)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			dbFailure(w, err)
			return
		}
		if len(user.credentials) == 0 {
			// Always return an allow-list for named login, including unknown accounts.
			var dummy [32]byte
			rand.Read(dummy[:])
			user = passkeyUser{handle: dummy[:], credentials: []webauthn.Credential{{ID: dummy[:]}}}
			state.UserID = 0
		}
		options, session, err = p.engine.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		http.Error(w, "无法开始 Passkey 登录。", 400)
		return
	}
	state.Session = *session
	p.begin(w, r, "login", options, state)
}

func (p passkeyService) finishLogin(w http.ResponseWriter, r *http.Request) {
	event := audit.Event{Kind: "account_login", Method: "passkey", Result: "failure", Reason: "invalid_credentials"}
	defer func() { audit.Write(p.c.store.DB, r, event) }()
	state, ok := p.consume(w, r, "login")
	if !ok {
		return
	}
	event.Username = state.Username
	response, err := protocol.ParseCredentialRequestResponseBytes([]byte(r.PostForm.Get("credential")))
	if err != nil {
		http.Error(w, "Passkey 登录未通过。", 401)
		return
	}
	tx, err := p.c.store.DB.BeginTx(r.Context(), nil)
	if err != nil {
		event.Reason = "unavailable"
		dbFailure(w, err)
		return
	}
	defer tx.Rollback()
	account, key, err := p.verifyLogin(r.Context(), tx, state, response)
	if err != nil || key.Authenticator.CloneWarning {
		http.Error(w, "Passkey 登录未通过。", 401)
		return
	}
	data, err := json.Marshal(key)
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `UPDATE passkeys SET credential=$3
		WHERE rp_id=$1 AND credential_id=$2 AND user_id=$4 AND deleted_at IS NULL`, p.engine.Config.RPID, key.ID, data, account.id)
	}
	var session store.IssuedSession
	if err == nil {
		session, err = store.IssueControlSession(r.Context(), tx, account.id)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		event.Reason = "unavailable"
		dbFailure(w, err)
		return
	}
	event.Username, event.Result, event.Reason = account.name, "success", ""
	setControlCookie(w, r, session)
	passkeyJSON(w, map[string]string{"redirect": state.Continue})
}

func (p passkeyService) verifyLogin(ctx context.Context, tx *sql.Tx, state passkeyChallenge, response *protocol.ParsedCredentialAssertionData) (passkeyUser, *webauthn.Credential, error) {
	var account passkeyUser
	var key *webauthn.Credential
	var err error
	if state.Discoverable {
		_, key, err = p.engine.ValidatePasskeyLogin(func(rawID, handle []byte) (webauthn.User, error) {
			var id int64
			err := tx.QueryRowContext(ctx, `SELECT u.id FROM users u JOIN passkeys k ON k.user_id=u.id
				WHERE k.rp_id=$1 AND k.credential_id=$2 AND uuid_send(u.passkey_handle)=$3
				AND k.discoverable AND k.deleted_at IS NULL`, p.engine.Config.RPID, rawID, handle).Scan(&id)
			if err == nil {
				account, err = p.account(ctx, tx, id)
			}
			return account, err
		}, state.Session, response)
	} else {
		account, err = p.account(ctx, tx, state.UserID)
		if err == nil {
			key, err = p.engine.ValidateLogin(account, state.Session, response)
		}
	}
	return account, key, err
}
