package console

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

// datetime-local has no offset. The editor labels its time zone explicitly.
var editorZone = time.FixedZone("UTC+8", 8*60*60)

const editorTime = "2006-01-02T15:04"

type passwordRow struct {
	ID               int64
	Name             string
	Enabled, Expired bool
	ExpiresAt        string
}

func passwordRows(items []store.SitePassword) []passwordRow {
	rows := make([]passwordRow, 0, len(items))
	for _, item := range items {
		row := passwordRow{ID: item.ID, Name: item.Name, Enabled: item.Enabled, Expired: item.Expired}
		if item.ExpiresAt != nil {
			row.ExpiresAt = item.ExpiresAt.In(editorZone).Format(editorTime + ":05.999")
		}
		rows = append(rows, row)
	}
	return rows
}

func passwordExpiry(value string) (*time.Time, error) {
	if value == "" {
		return nil, nil
	}
	layout := editorTime
	if len(value) > len(editorTime) {
		layout += ":05"
	}
	t, err := time.ParseInLocation(layout, value, editorZone)
	if err != nil {
		return nil, errors.New("请输入有效的到期日期与时间。")
	}
	return &t, nil
}

func passwordAnchor(id int64) string { return fmt.Sprintf("/sites/%d/edit#passwords", id) }

// Group credentials share the same controls, but are always scoped to their
// owner by the store. Never treat a group ID as a site ID in the audit.
func groupCredential(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/site-groups/") }
func credentialBack(r *http.Request, id int64) string {
	if groupCredential(r) {
		return fmt.Sprintf("/site-groups/%d/edit#passwords", id)
	}
	return passwordAnchor(id)
}
func savedCredential(w http.ResponseWriter, r *http.Request, ownerID, passwordID int64) {
	if groupCredential(r) {
		audit.ManagementTarget(r, passwordID, 0, fmt.Sprintf("网站组 #%d", ownerID))
	} else {
		audit.ManagementTarget(r, passwordID, ownerID, "")
	}
	target := strings.Replace(credentialBack(r, ownerID), "#", "?saved=password#", 1)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func passwordID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("password"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return 0, false
	}
	return id, true
}

func (c console) passwordError(w http.ResponseWriter, r *http.Request, user store.User, siteID int64, err error) {
	var status int
	var msg string
	switch {
	case errors.Is(err, store.ErrDuplicateSitePassword):
		status, msg = 409, "该站点已有相同密码，请更换密码后重试。"
	case errors.Is(err, store.ErrBadInput):
		status, msg = 400, "请检查密码名称、长度和到期时间。"
	default:
		status, msg = formResult(err)
	}
	c.render(w, r, status, "password.html", map[string]any{"user": user, "title": "站点密码", "error": msg, "back": credentialBack(r, siteID)})
}

func (c console) createPassword(w http.ResponseWriter, r *http.Request, user store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	expiry, err := passwordExpiry(r.PostForm.Get("expires_at"))
	if err != nil {
		c.passwordError(w, r, user, id, store.ErrBadInput)
		return
	}
	create := c.store.CreateSitePassword
	if groupCredential(r) {
		create = c.store.CreateSiteGroupPassword
	}
	password, err := create(r.Context(), id, r.PostForm.Get("name"), r.PostForm.Get("password"), expiry)
	if err != nil {
		c.passwordError(w, r, user, id, err)
		return
	}
	savedCredential(w, r, id, password.ID)
}

func (c console) editPassword(w http.ResponseWriter, r *http.Request, user store.User) {
	siteID, ok := formID(w, r)
	if !ok {
		return
	}
	id, ok := passwordID(w, r)
	if !ok {
		return
	}
	expiry, err := passwordExpiry(r.PostForm.Get("expires_at"))
	if err != nil {
		c.passwordError(w, r, user, siteID, store.ErrBadInput)
		return
	}
	update := c.store.UpdateSitePassword
	if groupCredential(r) {
		update = c.store.UpdateSiteGroupPassword
	}
	err = update(r.Context(), siteID, id, r.PostForm.Get("name"), r.PostForm.Has("enabled"), expiry)
	if err != nil {
		c.passwordError(w, r, user, siteID, err)
		return
	}
	savedCredential(w, r, siteID, id)
}

func (c console) revealPassword(w http.ResponseWriter, r *http.Request, user store.User) {
	siteID, ok := formID(w, r)
	if !ok {
		return
	}
	id, ok := passwordID(w, r)
	if !ok {
		return
	}
	reveal := c.store.RevealSitePassword
	if groupCredential(r) {
		reveal = c.store.RevealSiteGroupPassword
		audit.ManagementTarget(r, id, 0, fmt.Sprintf("网站组 #%d", siteID))
	}
	secret, err := reveal(r.Context(), siteID, id)
	if err != nil {
		c.passwordError(w, r, user, siteID, err)
		return
	}
	if r.Header.Get("Accept") == "text/plain" {
		plaintextPassword(w, secret)
		return
	}
	c.render(w, r, 200, "password.html", map[string]any{"user": user, "title": "查看站点密码", "secret": secret, "reveal_url": r.URL.Path, "back": credentialBack(r, siteID)})
}

func plaintextPassword(w http.ResponseWriter, secret string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, secret)
}
