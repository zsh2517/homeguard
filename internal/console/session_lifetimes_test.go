package console

import (
	"net/http/httptest"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestLifetimeField(t *testing.T) {
	for _, tc := range []struct {
		minutes     int
		value, unit string
	}{
		{1, "1", "minutes"},
		{61, "61", "minutes"},
		{720, "12", "hours"},
		{1440, "1", "days"},
		{store.MaxSessionMinutes, "365", "days"},
	} {
		var field lifetimeField
		field.set(tc.minutes)
		if got, ok := field.minutes(); !ok || got != tc.minutes || field.Value != tc.value || field.Unit != tc.unit {
			t.Errorf("round trip for %d minutes = %+v, %d, %t", tc.minutes, field, got, ok)
		}
	}
	for _, tc := range []lifetimeField{
		{Value: "-1", Unit: "days"},
		{Value: "0", Unit: "minutes"},
		{Value: "1.5", Unit: "hours"},
		{Value: "366", Unit: "days"},
		{Value: "8761", Unit: "hours"},
		{Value: "525601", Unit: "minutes"},
		{Value: "9223372036854775807", Unit: "days"},
		{Value: "12", Unit: "seconds"},
		{Value: "12"},
	} {
		if _, ok := tc.minutes(); ok {
			t.Errorf("accepted invalid duration %+v", tc)
		}
	}
}

func TestSessionSettingsAndInvitationControls(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	render := func(tab string, data map[string]any, want ...string) string {
		t.Helper()
		data["user"] = store.User{ID: 1, Role: "admin"}
		data["system_tab"] = tab
		data["csrf_token"] = "test-csrf"
		w := httptest.NewRecorder()
		if err := renderer.Render(w, 200, "system-"+tab+".html", data); err != nil {
			t.Fatal(err)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Error("sensitive page must not be cached")
		}
		body := w.Body.String()
		for _, item := range append(want, `name="csrf_token" value="test-csrf"`, `href="/system/`+tab+`" aria-current="page"`) {
			if !strings.Contains(body, item) {
				t.Errorf("system %s page missing %q", tab, item)
			}
		}
		return body
	}
	render("sessions", map[string]any{"fields": []lifetimeField{
		{Name: "control", Value: "3", Unit: "days"},
		{Name: "site", Value: "23", Unit: "minutes"},
	}}, `name="control_value"`, `name="control_unit"`, `value="days" selected`, `name="site_value"`, `name="site_unit"`, `value="minutes" selected`)
	page := render("invitations", map[string]any{"invites": []inviteRow{{ID: 13, CanReveal: true}, {ID: 14}}},
		`action="/system/invitations/13/reveal"`, `aria-label="显示邀请码"`, `aria-label="复制邀请码"`, `aria-label="复制邀请链接"`,
		`data-copy-link`, `src="/assets/password-actions.js"`, "旧版仅存摘要")
	if strings.Contains(page, "/14/reveal") || strings.Contains(page, "/register?invite=") {
		t.Error("unexpected reveal action for legacy code or unmasked invitation link")
	}
}
