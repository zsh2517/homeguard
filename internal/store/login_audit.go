package store

import (
	"errors"
	"net/http"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/audit"
)

// LoginRequest records the account decision for either control-plane login form.
func (s *Store) LoginRequest(r *http.Request, username, password string) (User, IssuedSession, error) {
	var user User
	var session IssuedSession
	var err error
	if len(password) < 8 || len(password) > 72 {
		err = ErrCredentials
	} else {
		user, session, err = s.loginSession(r.Context(), username, password)
	}
	event := audit.Event{Kind: "account_login", Method: "account", Result: "success", Username: username}
	if err != nil {
		event.Result = "failure"
		if errors.Is(err, ErrCredentials) {
			event.Reason = "invalid_credentials"
			event.Attempt = password
		} else {
			event.Reason = "unavailable"
		}
	}
	if entry := accesslog.Current(r); err == nil && entry != nil {
		entry.Username = user.Username
	}
	if s.DB != nil {
		audit.Write(s.DB, r, event)
	}
	return user, session, err
}
