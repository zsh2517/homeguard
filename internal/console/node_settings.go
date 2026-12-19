package console

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

func submittedNodeFallback(form url.Values) store.NodeFallback {
	value := store.NodeFallback{
		HTTPURL:   form.Get("http_url"),
		HTTPSAddr: form.Get("https_addr"),
	}
	// Clearing the TLS target also disables the optional TCP header, even
	// when the browser submitted the previous selection without JavaScript.
	if strings.TrimSpace(value.HTTPSAddr) != "" {
		value.ProxyProtocol = form.Get("proxy_protocol")
	}
	return value
}

func nodeSettingsURL(id int64) string {
	return "/nodes/" + strconv.FormatInt(id, 10) + "/settings"
}

// Bookmarks from 0.8.0 still take administrators to the fallback fields.
func (c console) legacyNodeFallback(w http.ResponseWriter, r *http.Request, _ store.User) {
	if id, ok := formID(w, r); ok {
		http.Redirect(w, r, nodeSettingsURL(id)+"#fallback", http.StatusSeeOther)
	}
}

func (c console) showNodeSettings(w http.ResponseWriter, r *http.Request, u store.User) {
	if id, ok := formID(w, r); ok {
		c.renderNodeSettings(w, r, u, id, "", nil)
	}
}

func (c console) renameNode(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	if err := c.store.RenameNode(r.Context(), id, r.PostForm.Get("name")); err != nil {
		c.renderNodeSettings(w, r, u, id, "name", err)
		return
	}
	http.Redirect(w, r, nodeSettingsURL(id)+"?saved=name", http.StatusSeeOther)
}

func (c console) nodeFallback(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	name, ok := c.activeNodeName(w, r, id)
	if !ok {
		return
	}
	audit.ManagementTarget(r, id, 0, name)
	if err := c.store.SetNodeFallback(r.Context(), id, submittedNodeFallback(r.PostForm)); err != nil {
		c.renderNodeSettings(w, r, u, id, "fallback", err)
		return
	}
	http.Redirect(w, r, nodeSettingsURL(id)+"?saved=fallback#fallback", http.StatusSeeOther)
}

// Each section submits independently. Only refill the failed form from POST.
func (c console) renderNodeSettings(w http.ResponseWriter, r *http.Request, u store.User, id int64, failed string, saveErr error) {
	name, ok := c.activeNodeName(w, r, id)
	if !ok {
		return
	}
	fallback, err := c.store.NodeFallback(r.Context(), id)
	if err != nil {
		status, msg := formResult(err)
		http.Error(w, msg, status)
		return
	}
	status, msg, saved, draft := http.StatusOK, "", r.URL.Query().Get("saved"), name
	if saveErr != nil {
		status, msg = formResult(saveErr)
		saved = ""
		switch failed {
		case "name":
			draft = r.PostForm.Get("name")
		case "fallback":
			fallback = submittedNodeFallback(r.PostForm)
		}
	}
	c.render(w, r, status, "node-settings.html", map[string]any{
		"title": "节点设置", "section": "nodes", "user": u,
		"node": store.GatewayNode{ID: id, Name: name}, "node_name": draft,
		"fallback": fallback, "saved": saved, "failed": failed, "settings_error": msg,
	})
}
