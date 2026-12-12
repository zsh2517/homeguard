package console

import (
	"net/http/httptest"
	"strings"
	"testing"

	"homelab-gateway/internal/mailer"
	"homelab-gateway/internal/store"
)

func TestRegistrationField(t *testing.T) {
	for _, tc := range []struct {
		err                   error
		username, field, hint string
	}{
		{store.ErrRegistrationInput, "_invalid", "username", "64"},
		{store.ErrRegistrationInput, "a", "password", "72 字节"},
		{store.ErrRegistrationName, "reader", "username", ""},
		{store.ErrInvalidInvite, "reader", "invite", ""},
		{store.ErrRegistrationClosed, "reader", "invite", ""},
		{store.ErrRegistrationDomain, "reader", "email", ""},
		{store.ErrInvalidEmail, "reader", "email", ""},
		{store.ErrEmailInUse, "reader", "email", ""},
	} {
		field, hint := registrationField(tc.err, tc.username)
		if field != tc.field || !strings.Contains(hint, tc.hint) {
			t.Errorf("registration error %q, username %q: field %q, hint %q", tc.err, tc.username, field, hint)
		}
	}
}

func TestProfileSavesNicknameAndMailTogether(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	if err := renderer.Render(page, 200, "profile.html", map[string]any{
		"user":          store.User{ID: 1, Username: "reader", Nickname: "昵称", Enabled: true},
		"primary_email": "primary@example.com", "email_lines": "alias@example.com",
	}); err != nil {
		t.Fatal(err)
	}
	_, form, ok := strings.Cut(page.Body.String(), `<form id="personal-info"`)
	form, _, closed := strings.Cut(form, "</form>")
	if !ok || !closed || strings.Contains(form, "<form") {
		t.Fatal("expected a single personal information form")
	}
	for _, field := range []string{`action="/profile"`, `name="nickname"`, `value="昵称"`, `name="primary_email"`,
		`value="primary@example.com"`, `name="emails"`, "alias@example.com", `data-dirty-guard`} {
		if !strings.Contains(form, field) {
			t.Errorf("profile form missing %q", field)
		}
	}
}

func TestMailEditorDistinguishesSavedAndAttemptedSettings(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"off", "smtp", "service"} {
		page := httptest.NewRecorder()
		if err := renderer.Render(page, 400, "system-mail.html", map[string]any{
			"user":        store.User{ID: 1, Username: "owner", Role: "admin", Enabled: true},
			"mail":        mailer.Config{Mode: "smtp", Host: "attempt.example.com", Username: "attempt"},
			"stored_mail": mailer.Config{Mode: mode, Host: "saved.example.com", Username: "saved", HasPassword: true},
		}); err != nil {
			t.Fatal(err)
		}
		body := page.Body.String()
		for _, part := range []string{`data-stored-host="saved.example.com"`, `data-stored-user="saved"`, "data-stored-password",
			`value="attempt.example.com"`, `value="attempt"`, `data-modes="smtp"`, `value="service" disabled`} {
			if !strings.Contains(body, part) {
				t.Errorf("saved mode %s: mail editor missing %q", mode, part)
			}
		}
		if strings.Contains(body, `action="/system/mail/test"`) != (mode == "smtp") {
			t.Errorf("saved mode %s: test mail form should only use saved SMTP settings", mode)
		}
	}
}
