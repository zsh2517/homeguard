package console

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"time"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
)

//go:embed static/nodes.js
var nodesScript []byte

func (c console) registerNodes(mux *http.ServeMux) {
	mux.HandleFunc("GET /nodes", c.authorized(true, c.listNodes))
	mux.HandleFunc("GET /nodes/status", c.authorized(true, c.nodeStatus))
	mux.HandleFunc("GET /nodes/{id}/fallback", c.authorized(true, c.nodeFallback))
	mux.HandleFunc("POST /nodes/{id}/fallback", c.managed("node.fallback", c.nodeFallback))
	mux.HandleFunc("GET /assets/nodes.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, nodesScript) })
	mux.HandleFunc("GET /nodes/{id}/proxy-config", c.authorized(true, c.exportNodeProxy))
	mux.HandleFunc("POST /nodes/{id}/proxy-config", c.managed("node.export_proxy", c.exportNodeProxy))
	mux.HandleFunc("GET /assets/node-proxy-export.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, nodeProxyExportScript) })
	mux.HandleFunc("GET /assets/node-install.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, nodeInstallScript) })
	mux.HandleFunc("POST /nodes", c.managed("node.create", c.createNode))
	mux.HandleFunc("POST /nodes/{id}/rename", c.managed("node.rename", c.renameNode))
	mux.HandleFunc("POST /nodes/{id}/rotate", c.managed("node.rotate", c.rotateNode))
	mux.HandleFunc("POST /nodes/{id}/token", c.managed("node.reveal", c.revealNode))
	mux.HandleFunc("POST /nodes/{id}/upgrade", c.managed("node.upgrade", c.upgradeNode))
	mux.HandleFunc("POST /nodes/{id}/restart", c.managed("node.restart", c.restartNode))
	mux.HandleFunc("POST /nodes/restart", c.managed("node.restart_control", c.restartControl))
	mux.HandleFunc("POST /nodes/upgrade", c.managed("node.upgrade_control", c.upgradeControl))
	mux.HandleFunc("GET /nodes/{id}/install", c.authorized(true, c.nodeInstall))
	mux.HandleFunc("POST /nodes/{id}/install", c.managed("node.install", c.nodeInstall))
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
	c.renderNodes(w, r, u, http.StatusOK, "", n, token)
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
		c.renderNodes(w, r, u, status, msg, store.GatewayNode{}, "")
		return
	}
	http.Redirect(w, r, "/nodes", http.StatusSeeOther)
}

type gatewayNodeRow struct {
	store.GatewayNode
	Seen       string
	SeenUnix   int64
	Status     string
	Sites      []store.Site
	Upgrade    nodeUpgradeView
	Settings   nodeConfigView
	CanRestart bool
}

// Keep the last report separate from live maintenance actions. A stored
// capability alone must never enable a button while the node is offline.
type nodeConfigView struct {
	ReportedAt, Platform, Local, Effective, Restart, Note string
}

func nodeSettings(n store.GatewayNode, live nodelink.UpgradeStatus, online bool) nodeConfigView {
	cfg := n.Config
	view := nodeConfigView{Local: "未上报", Effective: "等待连接"}
	if online {
		view.Effective, _ = upgradeIssue(live.Issue)
		if live.Allowed {
			view.Effective = "允许更新"
		}
	}
	if n.ID == store.SelfNodeID {
		view.Effective = "随控制面更新"
	}
	if cfg.ReportedAt != nil {
		view.ReportedAt = cfg.ReportedAt.In(auditZone).Format("2006-01-02 15:04:05 -07:00")
	}
	report := cfg.Report
	if report == nil {
		view.Note = "尚未收到节点配置。"
		return view
	}
	if report.OS != "" && report.Arch != "" {
		view.Platform = report.OS + "/" + report.Arch
	}
	if n.ID == store.SelfNodeID {
		return view
	}
	if report.Legacy {
		view.Note = "旧版节点未上报本机开关和具体限制原因。"
		view.Restart = "不支持"
		if report.CanRestart {
			view.Restart = "支持"
		}
	} else {
		view.Local, view.Restart = "禁止", "禁止"
		if report.AllowUpgrade {
			view.Local = "允许"
		}
		if report.CanRestart {
			view.Restart = "允许"
		}
	}
	if !online {
		switch {
		case report.UpgradeIssue != "":
			reason, hint := upgradeIssue(report.UpgradeIssue)
			view.Note = "上次连接时" + reason + "。" + hint
		case report.AllowUpgrade:
			view.Note = "上次连接时允许更新，当前离线。"
		default:
			view.Note = "上次连接时未允许更新，当前离线。"
		}
	}
	return view
}

func upgradeIssue(issue string) (string, string) {
	switch issue {
	case "local_disabled":
		return "本机未开启", "请在网关的 [app] 下设置 allowUpgrade = true，并重启该节点。"
	case "legacy_disabled":
		return "旧版不允许更新", "旧版节点未说明原因。请在节点本机检查更新开关、连接方式和程序目录权限。"
	case "transport":
		return "连接不支持更新", "请使用 HTTPS 连接控制面。同机部署也可使用 HTTP 和回环 IP 地址。"
	case "permissions":
		return "程序权限不符", "请核对程序和所在目录的所有者及权限。两者都应归服务用户所有，且仅所有者可写。"
	case "readonly":
		return "目录不可写", "服务无法写入程序目录。请检查目录权限、只读挂载和 systemd 的 ReadWritePaths。"
	case "capabilities":
		return "文件能力受限", "程序设置了 Linux 文件能力，无法安全替换。请在节点上手动更新。"
	case "unsupported":
		return "系统不支持更新", "远程更新仅支持 Linux 节点。"
	case "installer":
		return "更新初始化失败", "节点无法初始化更新，请检查本机启动日志。"
	default:
		return "不允许更新", "节点未提供可用的更新能力，请检查节点版本和启动日志。"
	}
}

type nodeUpgradeView struct {
	Version, TargetVersion, Status, Hint string
	ShowButton, Available                bool
}

func nodeUpgrade(id int64, live nodelink.UpgradeStatus) nodeUpgradeView {
	view := nodeUpgradeView{Version: live.Version, TargetVersion: live.TargetVersion}
	if view.Version == "" {
		view.Version = "—"
	}
	if id == store.SelfNodeID {
		view.Status = "随控制面更新"
		return view
	}
	if live.State == "offline" {
		return view
	}
	if !live.Allowed {
		view.Status, view.Hint = upgradeIssue(live.Issue)
		return view
	}
	view.ShowButton = true
	switch live.State {
	case "current":
		view.Hint = "无更新内容"
	case "available":
		view.Available = true
		view.Hint = "更新到 " + live.TargetVersion
	case "failed":
		view.Available = true
		view.Status = "上次更新失败"
		view.Hint = "重试更新到 " + live.TargetVersion
	case "queued":
		view.Status = "等待更新"
		view.Hint = "更新请求已提交"
	case "downloading":
		view.Status = "正在下载"
		view.Hint = "节点正在接收更新"
	case "restarting":
		view.Status = "等待节点重启"
		view.Hint = "节点重连后显示新版本"
	case "platform":
		view.Hint = "与当前控制面的平台不匹配"
	default:
		view.Hint = "当前控制面无法提供更新"
	}
	return view
}

func (c console) upgradeNode(w http.ResponseWriter, r *http.Request, _ store.User) {
	c.changeNode(w, r, true)
}

func (c console) restartNode(w http.ResponseWriter, r *http.Request, _ store.User) {
	c.changeNode(w, r, false)
}

func (c console) changeNode(w http.ResponseWriter, r *http.Request, upgrading bool) {
	id, ok := formID(w, r)
	if !ok {
		return
	}
	manager := c.nodes.Manager
	if id == store.SelfNodeID || manager == nil {
		http.Error(w, "此节点无法单独操作。", http.StatusConflict)
		return
	}

	var targetName string
	if targetName, ok = c.activeNodeName(w, r, id); !ok {
		return
	}
	audit.ManagementTarget(r, id, 0, targetName)
	request := manager.RequestRestart
	if upgrading {
		request = manager.RequestUpgrade
		status := manager.UpgradeStatus(id)
		audit.ManagementSettings(r.Context(), "version="+status.Version+" target_version="+status.TargetVersion)
		// Forms opened before this release do not include the selected version.
		if r.PostForm.Has("target_version") && r.PostForm.Get("target_version") != status.TargetVersion {
			http.Error(w, "目标版本已变更，请刷新节点管理页面并重新确认。", http.StatusConflict)
			return
		}
	}
	if err := request(id, func() error { return c.recordNodeAction(r, id, targetName) }); err != nil {
		if errors.Is(err, errNodeActionAudit) {
			http.Error(w, "无法记录管理操作，请重试。", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/nodes", http.StatusSeeOther)
}

var errNodeActionAudit = errors.New("cannot record node operation")

func (c console) recordNodeAction(r *http.Request, id int64, target string) error {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	tx, err := c.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return errNodeActionAudit
	}
	defer tx.Rollback()
	if err := audit.CommitManagement(ctx, tx, id, 0, target); err != nil {
		return errNodeActionAudit
	}
	return nil
}

func (c console) restartControl(w http.ResponseWriter, r *http.Request, u store.User) {
	c.changeControl(w, r, u, false)
}

func (c console) upgradeControl(w http.ResponseWriter, r *http.Request, u store.User) {
	c.changeControl(w, r, u, true)
}

func (c console) changeControl(w http.ResponseWriter, r *http.Request, u store.User, upgrading bool) {
	if c.nodes.RestartControl == nil {
		http.Error(w, "当前控制面无法通过网页重启。", http.StatusConflict)
		return
	}
	if !c.controlAction.CompareAndSwap(false, true) {
		http.Error(w, "控制面正在处理另一项重启请求。", http.StatusConflict)
		return
	}
	var restarting bool
	defer func() {
		if !restarting {
			c.controlAction.Store(false)
		}
	}()
	checksum := r.PostForm.Get("checksum")
	if upgrading {
		if c.nodes.ApplyUpdate == nil || c.nodes.StagedUpdate == nil {
			http.Error(w, "当前控制面无法应用待更新文件。", http.StatusConflict)
			return
		}
		decoded, err := hex.DecodeString(checksum)
		if err != nil || len(decoded) != 32 {
			http.Error(w, "待更新文件的 SHA-256 无效。", http.StatusBadRequest)
			return
		}
		checksum = hex.EncodeToString(decoded)
		if _, stagedChecksum, err := c.nodes.StagedUpdate(); err != nil || stagedChecksum != checksum {
			http.Error(w, "待更新文件已变更或不可用。请刷新节点管理页面。", http.StatusConflict)
			return
		}
		audit.ManagementSettings(r.Context(), "sha256="+checksum)
	}
	if err := c.recordNodeAction(r, 0, "控制面"); err != nil {
		http.Error(w, "无法记录管理操作，请重试。", http.StatusServiceUnavailable)
		return
	}
	if upgrading {
		if err := c.nodes.ApplyUpdate(r.Context(), checksum); err != nil {
			log.Printf("control update failed: %v", err)
			http.Error(w, "未能应用待更新文件。请核对文件后刷新节点管理页面。", http.StatusConflict)
			return
		}
	}
	restarting = true
	c.render(w, r, http.StatusAccepted, "node-restart.html", map[string]any{"title": "控制面正在重启", "section": "nodes", "user": u})
	_ = http.NewResponseController(w).Flush()
	c.nodes.RestartControl()
}

type controlUpdateView struct {
	Path, Checksum, Hint string
	Available            bool
}

func (c console) stagedControlUpdate() controlUpdateView {
	if c.nodes.StagedUpdate == nil {
		return controlUpdateView{Hint: "当前控制面无法应用待更新文件。"}
	}
	path, checksum, err := c.nodes.StagedUpdate()
	view := controlUpdateView{Path: path, Checksum: checksum}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		view.Hint = "待更新文件尚未就绪。"
	case err != nil:
		view.Hint = "无法读取待更新文件。"
	case c.nodes.ApplyUpdate == nil || c.nodes.RestartControl == nil:
		view.Hint = "当前控制面无法应用待更新文件。"
	default:
		view.Available = true
	}
	return view
}

func (c console) activeNodeName(w http.ResponseWriter, r *http.Request, id int64) (string, bool) {
	var name string
	err := c.store.DB.QueryRowContext(r.Context(), "SELECT name FROM gateway_nodes WHERE id=$1 AND deleted_at IS NULL", id).Scan(&name)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		http.NotFound(w, r)
	case err != nil:
		dbFailure(w, err)
	default:
		return name, true
	}
	return "", false
}

func (c console) listNodes(w http.ResponseWriter, r *http.Request, u store.User) {
	c.renderNodes(w, r, u, 200, "", store.GatewayNode{}, "")
}

func (c console) nodeRow(n store.GatewayNode) gatewayNodeRow {
	row := gatewayNodeRow{GatewayNode: n, Status: "未连接", Seen: "—"}
	var seen time.Time
	if n.LastSeen != nil {
		seen = *n.LastSeen
	}
	online := false
	version := nodelink.UpgradeStatus{State: "offline"}
	if c.nodes.Manager != nil {
		live, connected := c.nodes.Manager.LastSeen(n.ID)
		if live.After(seen) {
			seen = live
		}
		online = connected
		version = c.nodes.Manager.UpgradeStatus(n.ID)
	}
	if !online || version.State == "offline" {
		online = false
		version = nodelink.UpgradeStatus{State: "offline", Version: version.Version}
	}
	if version.Version == "" && n.Config.Report != nil {
		version.Version = n.Config.Report.Version
	}
	row.Upgrade = nodeUpgrade(n.ID, version)
	row.Settings = nodeSettings(n, version, online)
	row.CanRestart = online && version.CanRestart && n.ID != store.SelfNodeID
	if !seen.IsZero() {
		row.Seen = seen.In(auditZone).Format("2006-01-02 15:04:05 -07:00")
		row.SeenUnix = seen.Unix()
		row.Status = "离线"
	}
	if online {
		row.Status = "在线"
	}
	if version.Restarting {
		row.Status = "重启中"
	}
	return row
}

// Keep polling independent of the site list, credentials and staged binary checksum.
func (c console) nodeStatus(w http.ResponseWriter, r *http.Request, _ store.User) {
	w.Header().Set("Cache-Control", "no-store")
	nodes, err := c.store.GatewayNodes(r.Context())
	if err != nil {
		dbFailure(w, err)
		return
	}
	type snapshot struct {
		Name, Status, Seen string
		SeenUnix           int64
		CanRestart         bool
		Upgrade            nodeUpgradeView
		Config             nodeConfigView
	}
	result := make(map[int64]snapshot, len(nodes))
	for _, n := range nodes {
		row := c.nodeRow(n)
		result[n.ID] = snapshot{n.Name, row.Status, row.Seen, row.SeenUnix, row.CanRestart, row.Upgrade, row.Settings}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(result)
}

func (c console) createNode(w http.ResponseWriter, r *http.Request, u store.User) {
	node, token, err := c.store.CreateNode(r.Context(), r.PostForm.Get("name"))
	if err != nil {
		status, msg := formResult(err)
		c.renderNodes(w, r, u, status, msg, store.GatewayNode{}, "")
		return
	}
	c.renderNodes(w, r, u, http.StatusCreated, "", node, token)
}

func (c console) renderNodes(w http.ResponseWriter, r *http.Request, u store.User, status int, msg string, credentialNode store.GatewayNode, token string) {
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
	online, updates := 0, 0
	for _, n := range nodes {
		row := c.nodeRow(n)
		row.Sites = byNode[n.ID]
		if row.Status == "在线" {
			online++
		}
		if row.Upgrade.Available {
			updates++
		}
		rows = append(rows, row)
	}
	data := map[string]any{"title": "节点管理", "section": "nodes", "nodes": rows, "user": u, "error": msg,
		"online": online, "updates": updates,
		"created_name": credentialNode.Name, "created_id": credentialNode.ID, "token": token, "control_url": c.origin, "control_version": c.nodes.Version,
		"can_restart_control": c.nodes.RestartControl != nil, "control_update": c.stagedControlUpdate()}
	if status >= http.StatusBadRequest && r.URL.Path == "/nodes" {
		data["new_name"] = r.PostForm.Get("name")
		data["create_failed"] = true
	}
	if status == http.StatusCreated && token != "" {
		command, err := defaultNodeInstallCommand(c.origin, token)
		if err != nil {
			data["created_script_error"] = err.Error()
		} else {
			data["created_script"] = command
		}
	}
	c.render(w, r, status, "nodes.html", data)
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
