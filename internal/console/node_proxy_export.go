package console

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

type proxyExportSite struct {
	store.Site
	Checked bool
}

func proxyExportSelection(sites []store.Site, ids []string, initial bool) ([]proxyExportSite, []store.Site, error) {
	requested := make(map[string]bool, len(ids))
	for _, id := range ids {
		requested[id] = true
	}
	rows := make([]proxyExportSite, 0, len(sites))
	var selected []store.Site
	for _, site := range sites {
		// Leave existing front proxies for an independently served controller
		// untouched unless the administrator deliberately selects its route.
		checked := requested[strconv.FormatInt(site.ID, 10)]
		if initial {
			checked = !site.IsControl || site.Enabled
		}
		rows = append(rows, proxyExportSite{Site: site, Checked: checked})
		if checked {
			selected = append(selected, site)
		}
	}
	if !initial && len(selected) != len(requested) {
		return rows, nil, errors.New("部分所选站点未分配给此节点，请核对当前列表后重试。")
	}
	if !initial && len(selected) == 0 {
		return rows, nil, errors.New("请至少选择一个站点。")
	}
	return rows, selected, nil
}

func (c console) exportNodeProxy(w http.ResponseWriter, r *http.Request, u store.User) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	node, sites, err := c.store.NodeProxySites(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	audit.ManagementTarget(r, id, 0, node.Name)
	initial := r.Method != http.MethodPost
	preset, backend, certPaths := "nginx-http", "127.0.0.1:18448", ""
	if !initial {
		preset = r.PostForm.Get("preset")
		backend = r.PostForm.Get("backend")
		certPaths = r.PostForm.Get("cert_paths")
	}
	rows, selected, err := proxyExportSelection(sites, r.PostForm["site_ids"], initial)
	data := map[string]any{
		"title": "导出前置网关配置", "section": "nodes", "user": u, "node": node, "sites": rows,
		"presets": nodeProxyPresets, "preset": preset, "backend": backend, "cert_paths": certPaths,
	}
	status := http.StatusOK
	if !initial && err == nil {
		var config string
		config, err = renderNodeProxyConfig(preset, backend, certPaths, selected)
		if err == nil {
			audit.ManagementSettings(r.Context(), fmt.Sprintf("preset=%s sites=%d", preset, len(selected)))
			isCaddy := strings.HasPrefix(preset, "caddy-")
			extension := ".conf"
			if isCaddy {
				extension = ".caddy"
			}
			filename := "homeguard-node-" + strconv.FormatInt(id, 10) + extension
			if r.PostForm.Get("action") == "download" {
				w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write([]byte(config))
				return
			}
			data["config"], data["filename"], data["caddy"] = config, filename, isCaddy
		}
	}
	if err != nil {
		status, data["error"] = http.StatusBadRequest, err.Error()
	}
	c.render(w, r, status, "node-proxy-export.html", data)
}
