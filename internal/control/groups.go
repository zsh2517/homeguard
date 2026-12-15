package control

import (
	"context"
	"net/http"

	"homelab-gateway/internal/store"
)

func (a api) registerGroups(mux *http.ServeMux) {
	registerGroupAPI(mux, a, "/api/user-groups", "user_group", a.store.UserGroups, a.store.UserGroup, a.saveUserGroup, a.store.DeleteUserGroup)
	registerGroupAPI(mux, a, "/api/site-groups", "site_group", a.store.SiteGroups, a.store.SiteGroup, a.saveSiteGroup, a.store.DeleteSiteGroup)
}

func registerGroupAPI[T any](mux *http.ServeMux, a api, path, kind string,
	list func(context.Context) ([]T, error), get func(context.Context, int64) (T, error),
	save http.HandlerFunc, remove func(context.Context, int64) error) {
	mux.Handle("GET "+path, a.admin(func(w http.ResponseWriter, r *http.Request) {
		groups, err := list(r.Context())
		if err != nil {
			storeError(w, err)
			return
		}
		result(w, 200, groups)
	}))
	mux.Handle("GET "+path+"/{id}", a.admin(func(w http.ResponseWriter, r *http.Request) {
		id, ok := objectID(w, r)
		if !ok {
			return
		}
		g, err := get(r.Context(), id)
		if err != nil {
			storeError(w, err)
			return
		}
		result(w, 200, g)
	}))
	mux.Handle("POST "+path, a.managed(kind+".create", save))
	mux.Handle("PUT "+path+"/{id}", a.managed(kind+".update", save))
	mux.Handle("DELETE "+path+"/{id}", a.managed(kind+".delete", func(w http.ResponseWriter, r *http.Request) {
		id, ok := objectID(w, r)
		if !ok {
			return
		}
		if err := remove(r.Context(), id); err != nil {
			storeError(w, err)
			return
		}
		w.WriteHeader(204)
	}))
}

func (a api) saveUserGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := objectID(w, r)
	var g store.UserGroup
	if !ok || !decode(w, r, &g) {
		return
	}
	g.ID = id
	saved, err := a.store.SaveUserGroup(r.Context(), g)
	groupSaved(w, id, saved, err)
}

func (a api) saveSiteGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := objectID(w, r)
	var body struct {
		store.SiteGroup
		UserAuth     *bool `json:"user_auth"`
		PasswordAuth *bool `json:"password_auth"`
	}
	if !ok || !decode(w, r, &body) {
		return
	}
	body.ID = id
	saved, err := a.store.SaveSiteGroupAPI(r.Context(), body.SiteGroup, body.UserAuth, body.PasswordAuth)
	groupSaved(w, id, saved, err)
}

func groupSaved(w http.ResponseWriter, id int64, g any, err error) {
	if err != nil {
		storeError(w, err)
		return
	}
	if id == 0 {
		result(w, 201, g)
		return
	}
	result(w, 200, g)
}
