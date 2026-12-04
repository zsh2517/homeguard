package console

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
	for _, path := range []string{"/nodes/1/rename", "/nodes/9/delete", "/nodes/9/rename", "/nodes/9/token", "/nodes/9/rotate", "/nodes/9/install"} {
		if !strings.Contains(page, path) {
			t.Errorf("missing %s", path)
		}
	}
	for _, path := range []string{"/nodes/1/token", "/nodes/1/rotate", "/nodes/1/delete", "/nodes/1/install", "id=\"node-token\""} {
		if strings.Contains(page, path) {
			t.Errorf("unexpected credential/action %s", path)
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

func TestNodeActionsRejectUnverifiedForms(t *testing.T) {
	handler, err := New(&store.Store{}, "http://home.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/nodes/upgrade", "/nodes/restart", "/nodes/2/upgrade", "/nodes/2/restart", "/nodes/2/install"} {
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
