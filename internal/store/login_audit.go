package store

import (
	"errors"
	"net/http"

	"homelab-gateway/internal/audit"
)

// LoginRequest records the account decision for either control-plane login form.
func (s *Store) LoginRequest(r *http.Request, username, password string) (User, string, error) {
	var user User
	var token string
	var err error
	if len(password) < 8 || len(password) > 72 {
		err = ErrCredentials
	} else {
		user, token, err = s.Login(r.Context(), username, password)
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
	if s.DB != nil {
		audit.Write(s.DB, r, event)
	}
	return user, token, err
}
