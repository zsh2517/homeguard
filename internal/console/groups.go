package console

import (
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

//go:embed static/permissions.js
var permissionScript []byte

func (c console) registerGroups(mux *http.ServeMux) {
	mux.HandleFunc("GET /assets/permissions.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, permissionScript) })
	for _, kind := range []string{"site", "user"} {
		base := "/" + kind + "-groups"
		op := kind + "_group."
		editor := c.userGroupForm
		if kind == "site" {
			editor = c.siteGroupForm
		}
		mux.HandleFunc("GET "+base, c.authorized(true, c.groupList))
		mux.HandleFunc("GET "+base+"/new", c.authorized(true, editor))
		mux.HandleFunc("GET "+base+"/{id}/edit", c.authorized(true, editor))
		mux.HandleFunc("POST "+base, c.managed(op+"create", editor))
		mux.HandleFunc("POST "+base+"/{id}", c.managed(op+"update", editor))
		mux.HandleFunc("POST "+base+"/{id}/delete", c.managed(op+"delete", c.deleteGroup))
	}
	mux.HandleFunc("POST /site-groups/{id}/passwords", c.managed("site_group_password.create", c.createPassword))
	mux.HandleFunc("POST /site-groups/{id}/passwords/{password}", c.managed("site_group_password.update", c.editPassword))
	mux.HandleFunc("POST /site-groups/{id}/passwords/{password}/reveal", c.managed("site_group_password.reveal", c.revealPassword))
}

func (c console) groupList(w http.ResponseWriter, r *http.Request, u store.User) {
	d, err := c.permissionDirectory(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	data := map[string]any{"user": u, "users": d.users, "user_groups": d.groups, "title": "用户组", "section": "user-groups", "base": "/user-groups"}
	if r.URL.Path == "/site-groups" {
		sites, err := c.store.Sites(r.Context())
		if err != nil {
			dbFailure(w, err)
			return
		}
		data["title"], data["section"], data["base"] = "网站组", "site-groups", "/site-groups"
		data["site_groups"] = d.siteGroupRows(sites)
	}
	if r.URL.Query().Get("saved") == "1" {
		data["notice"] = "设置已保存。"
	}
	c.render(w, r, 200, "groups.html", data)
}

func (c console) deleteGroup(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	audit.ManagementTarget(r, id, 0, "")
	var err error
	target := "/user-groups"
	if strings.HasPrefix(r.URL.Path, "/site-groups/") {
		target = "/site-groups"
		err = c.store.DeleteSiteGroup(r.Context(), id)
	} else {
		err = c.store.DeleteUserGroup(r.Context(), id)
	}
	if err != nil {
		status, msg := formResult(err)
		http.Error(w, msg, status)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (c console) userGroupForm(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	g := store.UserGroup{ID: id}
	var err error
	action, title := "/user-groups", "新建用户组"
	if id != 0 {
		title = "编辑用户组"
		action += "/" + strconv.FormatInt(id, 10)
		g, err = c.store.UserGroup(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			dbFailure(w, err)
			return
		}
	}
	status, msg := 200, ""
	if r.Method == http.MethodPost {
		g.Name = r.PostForm.Get("name")
		g.UserIDs, err = selectedIDs(r.PostForm, "user_ids")
		if err == nil {
			var saved store.UserGroup
			saved, err = c.store.SaveUserGroup(r.Context(), g)
			if err == nil {
				audit.ManagementTarget(r, saved.ID, 0, saved.Name)
				http.Redirect(w, r, "/user-groups?saved=1", http.StatusSeeOther)
				return
			}
		}
		status, msg = formResult(err)
	}
	users, err := c.store.Users(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	c.render(w, r, status, "user-group.html", map[string]any{"title": title, "section": "user-groups", "user": u, "users": users, "group": g, "action": action, "error": msg})
}

func setGroupAccess(g *store.SiteGroup, form url.Values) error {
	g.Name = form.Get("name")
	ids, err := selectedIDs(form, "site_ids")
	if err != nil {
		return err
	}
	g.SiteIDs = ids
	v, err := submittedSite(form, g.ID)
	g.Policy, g.UserAuth, g.PasswordAuth = v.Policy, v.UserAuth, v.PasswordAuth
	if err != nil {
		return fmt.Errorf("%w: %s", store.ErrBadInput, err)
	}
	if v.AllowedUserIDs != nil {
		g.AllowedUserIDs = v.AllowedUserIDs
	}
	if v.AllowedUserGroupIDs != nil {
		g.AllowedUserGroupIDs = v.AllowedUserGroupIDs
	}
	return nil
}

func (c console) siteGroupForm(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	g := store.SiteGroup{ID: id, UserAuth: true, Policy: "allowlist"}
	var err error
	action, title := "/site-groups", "新建网站组"
	if id > 0 {
		title = "编辑网站组"
		action += "/" + strconv.FormatInt(id, 10)
		g, err = c.store.SiteGroup(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			dbFailure(w, err)
			return
		}
	}
	private, account, password := g.PrivateAccess()
	status, msg := 200, ""
	if r.Method == http.MethodPost {
		err = setGroupAccess(&g, r.PostForm)
		if err == nil {
			var saved store.SiteGroup
			saved, err = c.store.SaveSiteGroup(r.Context(), g)
			if err == nil {
				audit.ManagementTarget(r, saved.ID, 0, saved.Name)
				target := "/site-groups?saved=1"
				if (id == 0 || r.PostForm.Get("after_save") == "passwords") && g.PasswordAuth && g.Policy != "public" {
					target = fmt.Sprintf("/site-groups/%d/edit?saved=site#passwords", saved.ID)
				}
				http.Redirect(w, r, target, http.StatusSeeOther)
				return
			}
		}
		status, msg = formResult(err)
	}
	if g.Policy == "public" {
		g.UserAuth, g.PasswordAuth = account, password
	} else if !g.UserAuth {
		g.Policy = private
	} else {
		private = g.Policy
	}
	d, err := c.permissionDirectory(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	sites, err := c.store.Sites(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	available := make([]siteRow, 0, len(sites))
	for _, row := range siteRows(sites) {
		if !row.IsControl && (row.SiteGroupID == 0 || row.SiteGroupID == id) {
			d.describe(&row)
			available = append(available, row)
		}
	}
	var passwords []passwordRow
	if id > 0 {
		items, err := c.store.SiteGroupPasswords(r.Context(), id)
		if err != nil {
			dbFailure(w, err)
			return
		}
		passwords = passwordRows(items)
	}
	c.render(w, r, status, "site-group.html", map[string]any{"title": title, "section": "site-groups", "user": u, "site": g, "sites": available, "action": action, "error": msg, "private_policy": private, "users": d.users, "user_groups": d.groups, "group_editor": true, "passwords": passwords})
}
