package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5/pgconn"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/turnstile"
)

type api struct {
	store         *store.Store
	controlDomain string
}

func New(s *store.Store, controlDomain string) http.Handler {
	a := api{s, controlDomain}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", a.login)
	mux.HandleFunc("POST /api/logout", a.logout)
	mux.HandleFunc("GET /api/me", a.me)
	mux.Handle("GET /api/users", a.admin(a.users))
	mux.Handle("POST /api/users", a.managed("user.create", a.saveUser))
	mux.Handle("PUT /api/users/{id}", a.managed("user.update", a.saveUser))
	mux.Handle("DELETE /api/users/{id}", a.managed("user.delete", a.deleteUser))
	mux.Handle("GET /api/sites", a.admin(a.sites))
	mux.Handle("POST /api/sites", a.managed("site.create", a.saveSite))
	mux.Handle("PUT /api/sites/{id}", a.managed("site.update", a.saveSite))
	mux.Handle("DELETE /api/sites/{id}", a.managed("site.delete", a.deleteSite))
	a.registerGroups(mux)
	cross := http.NewCrossOriginProtection()
	cross.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fail(w, 403, "cross-origin request rejected") }))
	handler := cross.Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		handler.ServeHTTP(w, r)
	})
}

func result(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, code int, msg string) {
	result(w, code, map[string]string{"error": msg})
}

func storeError(w http.ResponseWriter, err error) {
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, store.ErrBadInput), errors.Is(err, store.ErrInvalidEmail), errors.Is(err, store.ErrPrimaryRequired), errors.Is(err, store.ErrImmutableUsername):
		fail(w, 400, err.Error())
	case errors.Is(err, store.ErrEmailInUse):
		fail(w, 409, err.Error())
	case errors.Is(err, sql.ErrNoRows):
		fail(w, 404, "resource not found")
	case errors.Is(err, store.ErrLastAdmin):
		fail(w, 409, err.Error())
	case errors.As(err, &pg) && pg.Code == "23505":
		if pg.ConstraintName == "user_groups_live_name" || pg.ConstraintName == "site_groups_live_name" {
			fail(w, 409, "group name is already in use")
			return
		}
		fail(w, 409, "username or site domain is already in use")
	case errors.As(err, &pg) && pg.Code == "23503":
		fail(w, 400, "unknown user or site")
	default:
		log.Printf("control database operation failed: %T", err)
		fail(w, 503, "database unavailable")
	}
}

func decode(w http.ResponseWriter, r *http.Request, body any) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		fail(w, 415, "expected application/json")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	d.DisallowUnknownFields()
	if err = d.Decode(body); err != nil {
		fail(w, 400, "invalid JSON body")
		return false
	}
	if d.Decode(new(any)) != io.EOF {
		fail(w, 400, "expected one JSON object")
		return false
	}
	return true
}
func objectID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	if r.Method == http.MethodPost {
		return 0, true
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, 400, "invalid ID")
		return 0, false
	}
	return id, true
}
func setSessionCookie(w http.ResponseWriter, r *http.Request, raw string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: store.ControlCookie, Value: raw, Path: "/", Secure: r.TLS != nil, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func (a api) login(w http.ResponseWriter, r *http.Request) {
	var data struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Captcha  string `json:"cf-turnstile-response"`
	}
	if !decode(w, r, &data) {
		return
	}
	if err := turnstile.Check(r, a.store.DB, turnstile.Login, data.Captcha); err != nil {
		status, reason, message := turnstile.Failure(err)
		audit.Write(a.store.DB, r, audit.Event{Kind: "account_login", Method: "account", Result: "failure", Reason: reason, Username: data.Username})
		fail(w, status, message)
		return
	}
	u, session, err := a.store.LoginRequest(r, data.Username, data.Password)
	if errors.Is(err, store.ErrCredentials) {
		fail(w, 401, err.Error())
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	setSessionCookie(w, r, session.Token, session.MaxAge)
	result(w, 200, u)
}
func (a api) logout(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	_, sid, err := a.store.ControlSession(r.Context(), r)
	if err == nil {
		_, err = a.store.DB.ExecContext(r.Context(), "DELETE FROM control_sessions WHERE id=$1", sid)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		storeError(w, err)
		return
	}
	setSessionCookie(w, r, "", -1)
	w.WriteHeader(204)
}

func (a api) session(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	u, _, err := a.store.ControlSession(r.Context(), r)
	if errors.Is(err, sql.ErrNoRows) {
		audit.ManagementFailed(r, "login_required")
		fail(w, 401, "login required")
		return store.User{}, false
	}
	if err != nil {
		storeError(w, err)
		return store.User{}, false
	}
	return u, true
}
func (a api) managed(operation string, next http.HandlerFunc) http.HandlerFunc {
	return audit.Manage(a.store.DB, "api", operation, a.admin(next))
}

func (a api) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.session(w, r)
		if !ok {
			return
		}
		audit.ManagementActor(r, u.ID, u.Username)
		if u.Role != "admin" {
			audit.ManagementFailed(r, "admin_required")
			fail(w, 403, "administrator access required")
			return
		}
		next(w, r)
	}
}
func (a api) me(w http.ResponseWriter, r *http.Request) {
	if u, ok := a.session(w, r); ok {
		result(w, 200, u)
	}
}
func (a api) users(w http.ResponseWriter, r *http.Request) {
	users, err := a.store.ManagedUsers(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	result(w, 200, users)
}
func (a api) saveUser(w http.ResponseWriter, r *http.Request) {
	id, ok := objectID(w, r)
	if !ok {
		return
	}
	var data struct {
		store.User
		Password     string  `json:"password"`
		Nickname     *string `json:"nickname"`
		PrimaryEmail *string `json:"primary_email"`
		AdminNote    *string `json:"admin_note"`
	}
	data.Enabled = true
	data.Role = "user"
	if !decode(w, r, &data) {
		return
	}
	data.ID = id
	if !store.ValidUser(data.User) {
		fail(w, 400, "expected a valid username and role")
		return
	}
	var hash string
	var err error
	if data.Password != "" || id == 0 {
		hash, err = store.HashPassword(data.Password)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
	}
	u, err := a.store.SaveManagedUser(r.Context(), data.User, hash, data.Nickname, data.PrimaryEmail, data.AdminNote)
	if err != nil {
		storeError(w, err)
		return
	}
	code := 200
	if id == 0 {
		code = 201
	}
	result(w, code, u)
}
func (a api) sites(w http.ResponseWriter, r *http.Request) {
	sites, err := a.store.Sites(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	result(w, 200, sites)
}
func (a api) saveSite(w http.ResponseWriter, r *http.Request) {
	id, ok := objectID(w, r)
	if !ok {
		return
	}
	data := struct {
		store.Site
		UserAuth               *bool   `json:"user_auth"`
		PasswordAuth           *bool   `json:"password_auth"`
		AccessLogMode          *string `json:"access_log_mode"`
		RequestLogMode         *string `json:"request_log_mode"`
		SiteGroupID            *int64  `json:"site_group_id"`
		PathAllowlist          *string `json:"path_allowlist"`
		IdentityHeaderKey      string  `json:"identity_header_key"`
		ClearIdentityHeaderKey bool    `json:"clear_identity_header_key"`
	}{Site: store.Site{Enabled: true}}
	if !decode(w, r, &data) {
		return
	}
	v := data.Site
	v.ID = id
	v.IdentityHeaderKey = data.IdentityHeaderKey
	v.ClearIdentityHeaderKey = data.ClearIdentityHeaderKey
	if data.SiteGroupID != nil {
		v.SiteGroupSet = true
		v.SiteGroupID = *data.SiteGroupID
	}
	if data.PathAllowlist != nil {
		v.PathAllowlistSet = true
		v.PathAllowlist = *data.PathAllowlist
	}
	if data.RequestLogMode != nil {
		if *data.RequestLogMode == "" {
			fail(w, 400, "request_log_mode must be off, basic or detailed")
			return
		}
		v.RequestLogMode = *data.RequestLogMode
	}
	if data.AccessLogMode != nil {
		if *data.AccessLogMode == "" {
			fail(w, 400, "access_log_mode must be off, brief or detailed")
			return
		}
		v.AccessLogMode = *data.AccessLogMode
	}
	if err := v.Normalize(a.controlDomain); err != nil {
		fail(w, 400, err.Error())
		return
	}
	v, err := a.store.SaveSiteAPI(r.Context(), v, data.UserAuth, data.PasswordAuth)
	if errors.Is(err, store.ErrBadInput) {
		fail(w, 400, err.Error())
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	code := 200
	if id == 0 {
		code = 201
	}
	result(w, code, v)
}
func (a api) deleteSite(w http.ResponseWriter, r *http.Request) {
	id, ok := objectID(w, r)
	if !ok {
		return
	}
	if err := a.store.DeleteSite(r.Context(), id); err != nil {
		storeError(w, err)
		return
	}
	w.WriteHeader(204)
}
