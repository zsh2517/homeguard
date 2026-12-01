package console

import (
	"homelab-gateway/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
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
	for _, path := range []string{"/nodes/1/rename", "/nodes/9/delete", "/nodes/9/rename", "/nodes/9/token", "/nodes/9/rotate"} {
		if !strings.Contains(page, path) {
			t.Errorf("missing %s", path)
		}
	}
	for _, path := range []string{"/nodes/1/token", "/nodes/1/rotate", "/nodes/1/delete", "id=\"node-token\""} {
		if strings.Contains(page, path) {
			t.Errorf("unexpected credential/action %s", path)
		}
	}
}
