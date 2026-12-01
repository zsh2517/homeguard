package console

import (
	"net/http"
	"strconv"
	"time"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

func (c console) registerNodes(mux *http.ServeMux) {
	mux.HandleFunc("GET /nodes", c.authorized(true, c.listNodes))
	mux.HandleFunc("GET /nodes/{id}/proxy-config", c.authorized(true, c.exportNodeProxy))
	mux.HandleFunc("POST /nodes/{id}/proxy-config", c.managed("node.export_proxy", c.exportNodeProxy))
	mux.HandleFunc("GET /assets/node-proxy-export.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, nodeProxyExportScript) })
	mux.HandleFunc("POST /nodes", c.managed("node.create", c.createNode))
	mux.HandleFunc("POST /nodes/{id}/rename", c.managed("node.rename", c.renameNode))
	mux.HandleFunc("POST /nodes/{id}/rotate", c.managed("node.rotate", c.rotateNode))
	mux.HandleFunc("POST /nodes/{id}/token", c.managed("node.reveal", c.revealNode))
	mux.HandleFunc("GET /nodes/{id}/delete", c.authorized(true, c.deleteNode))
	mux.HandleFunc("POST /nodes/{id}/delete", c.managed("node.delete", c.deleteNode))
}

func (c console) rotateNode(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	n, token, err := c.store.RotateNodeToken(r.Context(), id)
	if err != nil {
		status, msg := formResult(err)
		http.Error(w, msg, status)
		return
	}
	c.renderNodes(w, r, u, http.StatusOK, "", n.Name, token)
}

func (c console) revealNode(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	name, token, err := c.store.RevealNodeToken(r.Context(), id)
	if err != nil {
		status, msg := formResult(err)
		http.Error(w, msg, status)
		return
	}
	audit.ManagementTarget(r, id, 0, name)
	if r.Header.Get("Accept") == "text/plain" {
		plaintextPassword(w, token)
		return
	}
	c.render(w, r, 200, "password.html", map[string]any{"user": u, "title": "查看节点 Token", "secret": token, "credential_label": "Token", "reveal_url": r.URL.Path, "back": "/nodes", "back_label": "返回节点管理"})
}

func (c console) renameNode(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	if err := c.store.RenameNode(r.Context(), id, r.PostForm.Get("name")); err != nil {
		status, msg := formResult(err)
		c.renderNodes(w, r, u, status, msg, "", "")
		return
	}
	http.Redirect(w, r, "/nodes", http.StatusSeeOther)
}

type gatewayNodeRow struct {
	store.GatewayNode
	Seen   string
	Status string
	Sites  []store.Site
}

func (c console) listNodes(w http.ResponseWriter, r *http.Request, u store.User) {
	c.renderNodes(w, r, u, 200, "", "", "")
}

func (c console) createNode(w http.ResponseWriter, r *http.Request, u store.User) {
	node, token, err := c.store.CreateNode(r.Context(), r.PostForm.Get("name"))
	if err != nil {
		status, msg := formResult(err)
		c.renderNodes(w, r, u, status, msg, "", "")
		return
	}
	c.renderNodes(w, r, u, http.StatusCreated, "", node.Name, token)
}

func (c console) renderNodes(w http.ResponseWriter, r *http.Request, u store.User, status int, msg, name, token string) {
	nodes, err := c.store.GatewayNodes(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	sites, err := c.store.Sites(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	byNode := make(map[int64][]store.Site)
	for _, s := range sites {
		for _, id := range s.NodeIDs {
			byNode[id] = append(byNode[id], s)
		}
	}
	rows := make([]gatewayNodeRow, 0, len(nodes))
	for _, n := range nodes {
		row := gatewayNodeRow{GatewayNode: n, Status: "未连接", Seen: "—", Sites: byNode[n.ID]}
		var seen time.Time
		if n.LastSeen != nil {
			seen = *n.LastSeen
		}
		online := false
		if c.nodeActivity != nil {
			live, connected := c.nodeActivity(n.ID)
			if live.After(seen) {
				seen = live
			}
			online = connected
		}
		if !seen.IsZero() {
			row.Seen = seen.In(auditZone).Format("2006-01-02 15:04:05 -07:00")
			row.Status = "离线"
		}
		if online {
			row.Status = "在线"
		}
		rows = append(rows, row)
	}
	c.render(w, r, status, "nodes.html", map[string]any{"title": "节点管理", "section": "nodes", "nodes": rows, "user": u, "error": msg, "created_name": name, "token": token, "control_url": c.origin})
}

func (c console) deleteNode(w http.ResponseWriter, r *http.Request, u store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	if id == store.SelfNodeID {
		http.Error(w, "保留节点不可删除。", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodPost {
		if err := c.store.DeleteNode(r.Context(), id); err != nil {
			status, msg := formResult(err)
			http.Error(w, msg, status)
			return
		}
		http.Redirect(w, r, "/nodes", http.StatusSeeOther)
		return
	}
	nodes, err := c.store.GatewayNodes(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	for _, node := range nodes {
		if node.ID == id {
			audit.ManagementTarget(r, id, 0, node.Name)
			c.render(w, r, 200, "node-delete.html", map[string]any{"title": "删除网关节点", "section": "nodes", "user": u, "node": node})
			return
		}
	}
	http.NotFound(w, r)
}
