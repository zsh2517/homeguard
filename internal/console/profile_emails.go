package console

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

func submittedEmails(lines string) []string {
	values := []string{}
	for line := range strings.SplitSeq(lines, "\n") {
		if email := strings.TrimSpace(line); email != "" {
			values = append(values, email)
		}
	}
	return values
}

func secondaryEmailLines(u store.User) string {
	var others []string
	for _, email := range u.Emails {
		if email != u.PrimaryEmail {
			others = append(others, email)
		}
	}
	return strings.Join(others, "\n")
}

func optionalField(r *http.Request, field string) *string {
	if !r.PostForm.Has(field) {
		return nil
	}
	value := r.PostForm.Get(field)
	return &value
}

func (c console) saveProfileNickname(w http.ResponseWriter, r *http.Request, u store.User) {
	audit.ManagementTarget(r, u.ID, 0, u.Username)
	nickname := optionalField(r, "nickname")
	if nickname == nil {
		http.Error(w, "缺少昵称字段。", http.StatusBadRequest)
		return
	}
	err := c.store.SetOwnProfile(r.Context(), u.ID, nil, nil, nickname)
	c.finishProfileEdit(w, r, u, err, nil)
}

func (c console) saveProfileEmails(w http.ResponseWriter, r *http.Request, u store.User) {
	audit.ManagementTarget(r, u.ID, 0, u.Username)
	if !r.PostForm.Has("emails") {
		http.Error(w, "缺少邮箱字段。", http.StatusBadRequest)
		return
	}
	lines := r.PostForm.Get("emails")
	primary := optionalField(r, "primary_email")
	err := c.store.SetOwnProfile(r.Context(), u.ID, submittedEmails(lines), primary, nil)
	overrides := map[string]any{"email_lines": lines}
	if primary != nil {
		overrides["primary_email"] = *primary
	}
	c.finishProfileEdit(w, r, u, err, overrides)
}

func (c console) finishProfileEdit(w http.ResponseWriter, r *http.Request, u store.User, err error, overrides map[string]any) {
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			audit.ManagementFailed(r, "login_required")
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		status, msg := formResult(err)
		c.renderProfile(w, r, u, status, msg, overrides)
		return
	}
	http.Redirect(w, r, "/profile", http.StatusSeeOther)
}
