package console

import (
	"net/http"

	"homelab-gateway/internal/store"
)

func (c console) deleteUser(w http.ResponseWriter, r *http.Request, current store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	var username string
	err := c.store.DB.QueryRowContext(r.Context(), "SELECT username FROM users WHERE id=$1 AND deleted_at IS NULL", id).Scan(&username)
	if err != nil {
		status, msg := formResult(err)
		http.Error(w, msg, status)
		return
	}
	status := http.StatusOK
	data := map[string]any{"user": current, "username": username, "id": id, "title": "删除用户", "section": "users"}
	if r.Method == http.MethodPost {
		if err := c.store.DeleteUser(r.Context(), id); err == nil {
			http.Redirect(w, r, "/users", http.StatusSeeOther)
			return
		} else {
			var message string
			status, message = formResult(err)
			data["error"] = message
		}
	}
	c.render(w, r, status, "user-delete.html", data)
}
