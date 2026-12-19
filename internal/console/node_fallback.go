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

func (c console) nodeFallback(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	name, ok := c.activeNodeName(w, r, id)
	if !ok {
		return
	}
	var value store.NodeFallback
	var err error
	status, msg, notice := http.StatusOK, "", ""
	if r.Method == http.MethodPost {
		audit.ManagementTarget(r, id, 0, name)
		value = submittedNodeFallback(r.PostForm)
		if err = c.store.SetNodeFallback(r.Context(), id, value); err == nil {
			http.Redirect(w, r, "/nodes/"+strconv.FormatInt(id, 10)+"/fallback?saved=1", http.StatusSeeOther)
			return
		}
		status, msg = formResult(err)
	} else {
		value, err = c.store.NodeFallback(r.Context(), id)
		if err != nil {
			status, msg = formResult(err)
			http.Error(w, msg, status)
			return
		}
		if r.URL.Query().Get("saved") == "1" {
			notice = "节点回退设置已保存。"
		}
	}
	c.render(w, r, status, "node-fallback.html", map[string]any{
		"title": "节点回退设置", "section": "nodes", "user": u,
		"node": store.GatewayNode{ID: id, Name: name}, "fallback": value,
		"error": msg, "notice": notice,
	})
}
