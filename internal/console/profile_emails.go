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

func (c console) saveProfileEmails(w http.ResponseWriter, r *http.Request, u store.User) {
	audit.ManagementTarget(r, u.ID, 0, u.Username)
	if !r.PostForm.Has("emails") {
		http.Error(w, "缺少邮箱字段。", http.StatusBadRequest)
		return
	}
	lines := r.PostForm.Get("emails")
	if err := c.store.SetOwnEmails(r.Context(), u.ID, submittedEmails(lines)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			audit.ManagementFailed(r, "login_required")
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		status, msg := formResult(err)
		c.renderProfile(w, r, u, status, msg, map[string]any{"email_lines": lines})
		return
	}
	http.Redirect(w, r, "/profile", http.StatusSeeOther)
}
