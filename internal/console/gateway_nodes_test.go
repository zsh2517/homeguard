package console

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
)

func TestReservedNodeControlsFollowID(t *testing.T) {
	render, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	rows := []gatewayNodeRow{{GatewayNode: store.GatewayNode{ID: 1, Name: "Central network"}}, {GatewayNode: store.GatewayNode{ID: 9, Name: "SELF"}}}
	err = render.Render(out, 200, "nodes.html", map[string]any{"user": store.User{Username: "admin", Role: "admin"}, "nodes": rows, "title": "节点管理"})
	if err != nil {
		t.Fatal(err)
	}
	page := out.Body.String()
	for _, path := range []string{"/nodes/1/settings", "/nodes/9/settings", "运行信息", "已分配站点", "节点维护"} {
		if !strings.Contains(page, path) {
			t.Errorf("missing %s", path)
		}
	}
	for _, path := range []string{"/nodes/9/token", "/nodes/9/rotate", "/nodes/9/rename", "/nodes/9/delete", "id=\"node-token\""} {
		if strings.Contains(page, path) {
			t.Errorf("unexpected credential/action %s", path)
		}
	}
}

func TestNodeSettingsReservedAndRemote(t *testing.T) {
	render, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{1, 9} {
		out := httptest.NewRecorder()
		path := "/nodes/" + strconv.FormatInt(id, 10)
		err := render.Render(out, 400, "node-settings.html", map[string]any{
			"user": store.User{Username: "admin", Role: "admin"}, "csrf_token": "test-token",
			"node": store.GatewayNode{ID: id, Name: "test-node"}, "node_name": "<draft>",
			"failed": "name", "settings_error": "名称重复", "fallback": store.NodeFallback{HTTPURL: "http://edge.test"},
		})
		if err != nil {
			t.Fatal(err)
		}
		page := out.Body.String()
		for _, part := range []string{path + "/rename", path + "/fallback", path + "/proxy-config", "名称重复", "&lt;draft&gt;", "http://edge.test", "节点设置分区"} {
			if !strings.Contains(page, part) {
				t.Errorf("missing %q on %s", part, path)
			}
		}
		for _, op := range []string{"/delete", "/token", "/rotate", "/install"} {
			if strings.Contains(page, path+op) != (id != store.SelfNodeID) {
				t.Errorf("unexpected visibility of %s%s", path, op)
			}
		}
		if strings.Count(page, "data-unsaved") != 1 || strings.Contains(page, "<draft>") {
			t.Error("failed form must retain only its own escaped draft")
		}
	}
}

func TestNodeVersionControls(t *testing.T) {
	render, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	rows := []gatewayNodeRow{
		{GatewayNode: store.GatewayNode{ID: 1}, Upgrade: nodeUpgrade(1, nodelink.UpgradeStatus{Version: "0.2.0", Allowed: true, State: "current"})},
		{GatewayNode: store.GatewayNode{ID: 2}, Upgrade: nodeUpgrade(2, nodelink.UpgradeStatus{Version: "0.1.0", State: "disabled"})},
		{GatewayNode: store.GatewayNode{ID: 3}, Upgrade: nodeUpgrade(3, nodelink.UpgradeStatus{Version: "0.1.5", TargetVersion: "0.2.0", Allowed: true, State: "available"}), CanRestart: true},
		{GatewayNode: store.GatewayNode{ID: 4}, Upgrade: nodeUpgrade(4, nodelink.UpgradeStatus{Version: "0.2.0", Allowed: true, State: "current"})},
	}
	hash := strings.Repeat("a", 64)
	out := httptest.NewRecorder()
	err = render.Render(out, 200, "nodes.html", map[string]any{
		"user": store.User{Username: "admin", Role: "admin"}, "nodes": rows, "title": "节点管理",
		"control_version": "0.2.0", "can_restart_control": true, "csrf_token": "fixture",
		"control_update": controlUpdateView{Path: "/opt/homeguard/homeguard.next", Checksum: hash, Available: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := out.Body.String()
	for _, fragment := range []string{"控制面版本 0.2.0", "0.1.0", "不允许更新", "随控制面更新", "title=\"无更新内容\"", "disabled>更新",
		"更新并重启至 0.2.0", "确认更新并重启", `name="target_version" value="0.2.0"`, `src="/assets/nodes.js"`,
		"action=\"/nodes/3/upgrade\"", "action=\"/nodes/3/restart\"", "action=\"/nodes/restart\"", "action=\"/nodes/upgrade\"",
		"name=\"checksum\" value=\"" + hash + "\"", "/opt/homeguard/homeguard.next", "name=\"csrf_token\""} {
		if !strings.Contains(page, fragment) {
			t.Errorf("missing %q", fragment)
		}
	}
	for _, path := range []string{"/nodes/1/restart", "/nodes/1/upgrade", "/nodes/2/upgrade", "/nodes/4/upgrade"} {
		if strings.Contains(page, path) {
			t.Errorf("unexpected action %s", path)
		}
	}
}

type nodeStatusFixture struct {
	nodeManager
	seen   time.Time
	status nodelink.UpgradeStatus
}

func (f nodeStatusFixture) LastSeen(int64) (time.Time, bool) { return f.seen, true }
func (f nodeStatusFixture) UpgradeStatus(int64) nodelink.UpgradeStatus {
	if f.status.State != "" {
		return f.status
	}
	return nodelink.UpgradeStatus{Version: "0.1.9", TargetVersion: "0.2.0", Allowed: true, CanRestart: true, State: "available"}
}

func TestNodeHeartbeatAndMaintenance(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old := now.Add(-time.Hour)
	node := store.GatewayNode{ID: 2, LastSeen: &old}
	row := (console{}).nodeRow(node)
	if row.Status != "离线" || row.CanRestart || row.SeenUnix != old.Unix() {
		t.Fatalf("unconnected gateway: %+v", row)
	}
	c := console{nodes: NodeOptions{Manager: nodeStatusFixture{seen: now}}}
	row = c.nodeRow(node)
	if !row.CanRestart || !row.Upgrade.Available || row.Status != "在线" || row.SeenUnix != now.Unix() || row.Seen != "2026-12-01 08:00:00 +08:00" {
		t.Fatalf("incorrect live status: %+v", row)
	}
	row = c.nodeRow(store.GatewayNode{ID: store.SelfNodeID})
	if row.CanRestart || row.Upgrade.Available {
		t.Fatal("reserved node should follow control maintenance")
	}
}

func TestNodeUpgradeIssueHints(t *testing.T) {
	for issue, help := range map[string]string{
		"local_disabled":           "allowUpgrade",
		"legacy_disabled":          "未说明原因",
		"permissions":              "服务用户",
		"readonly":                 "ReadWritePaths",
		"capabilities":             "Linux 文件能力",
		"unsupported":              "仅支持 Linux",
		"installer":                "启动日志",
		"transport":                "HTTPS",
		"unrecognized-remote-data": "启动日志",
	} {
		view := nodeUpgrade(2, nodelink.UpgradeStatus{State: "disabled", Issue: issue})
		if view.Available || view.ShowButton || view.Status == "" || !strings.Contains(view.Hint, help) ||
			strings.Contains(view.Hint, "unrecognized-remote-data") {
			t.Errorf("incorrect handling for %q: %+v", issue, view)
		}
	}
}

func TestNodeReportSeparateFromLiveActions(t *testing.T) {
	stamp := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	report := &store.NodeReport{Version: "0.5.0", OS: "linux", Arch: "amd64", AllowUpgrade: true, CanRestart: true, UpgradeIssue: "readonly"}
	n := store.GatewayNode{ID: 2, LastSeen: &stamp, Config: store.NodeConfig{Report: report, ReportedAt: &stamp}}
	offline := (console{}).nodeRow(n)
	if offline.Upgrade.Version != report.Version || offline.Status != "离线" || offline.Upgrade.ShowButton || offline.CanRestart ||
		offline.Settings.Local != "允许" || offline.Settings.Platform != "linux/amd64" ||
		offline.Settings.ReportedAt != "2026-12-01 08:00:00 +08:00" || !strings.Contains(offline.Settings.Note, "ReadWritePaths") {
		t.Fatalf("offline node lost its last report or exposed a live action: %+v", offline)
	}
	online := (console{nodes: NodeOptions{Manager: nodeStatusFixture{seen: stamp}}}).nodeRow(n)
	restricted := nodeSettings(n, nodelink.UpgradeStatus{State: "disabled", Issue: "readonly"}, true)
	if restricted.Local != "允许" || restricted.Effective != "目录不可写" {
		t.Fatal("local permission and installer availability must be distinct", restricted)
	}
	if !online.Upgrade.Available || online.Upgrade.Version != "0.1.9" || online.Settings.Effective != "允许更新" || online.Settings.Note != "" {
		t.Fatal("stale report overrode live connection", online)
	}
	report.CanRestart, report.UpgradeIssue = false, ""
	manager := nodeStatusFixture{seen: stamp, status: nodelink.UpgradeStatus{
		Version: report.Version, TargetVersion: "0.6.0", State: "available", Allowed: true,
	}}
	upgradeOnly := (console{nodes: NodeOptions{Manager: manager}}).nodeRow(n)
	if !upgradeOnly.Upgrade.Available || upgradeOnly.CanRestart || upgradeOnly.Settings.Restart != "禁止" || upgradeOnly.Settings.Local != "允许" {
		t.Fatalf("upgrade and standalone restart must be independent: %+v", upgradeOnly)
	}
	n.Config.Report = &store.NodeReport{Version: "0.2.0", Legacy: true, AllowUpgrade: true}
	legacy := (console{}).nodeRow(n)
	if legacy.Settings.Local != "未上报" || !strings.Contains(legacy.Settings.Note, "上次连接时允许更新") {
		t.Fatal("legacy capability must not be taken as a local switch", legacy.Settings)
	}
	render, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	err = render.Render(w, 200, "nodes.html", map[string]any{
		"user":  store.User{Username: "admin", Role: "admin"},
		"nodes": []gatewayNodeRow{offline},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := w.Body.String()
	for _, part := range []string{"linux/amd64", "最近上报", "ReadWritePaths", "本机更新开关", "0.5.0"} {
		if !strings.Contains(page, part) {
			t.Errorf("missing report detail %q", part)
		}
	}
	for _, action := range []string{"/nodes/2/upgrade", "/nodes/2/restart", "/nodes/2/config", `name="allow_upgrade"`} {
		if strings.Contains(page, action) {
			t.Errorf("unexpected action %q", action)
		}
	}
}

func TestNodeActionsRejectUnverifiedForms(t *testing.T) {
	handler, err := New(&store.Store{}, "http://home.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/nodes/status", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login" {
		t.Fatalf("anonymous status request returned %d, expected a login redirect", response.Code)
	}
	for _, path := range []string{"/nodes/upgrade", "/nodes/restart", "/nodes/2/upgrade", "/nodes/2/restart", "/nodes/2/install", "/nodes/2/fallback"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("checksum=fake"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp := httptest.NewRecorder()
			handler.ServeHTTP(resp, req)
			if resp.Code != http.StatusForbidden {
				t.Fatalf("form without verified CSRF token returned %d", resp.Code)
			}
		})
	}
}
