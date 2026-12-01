package console

import (
	"net/http/httptest"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestExternalAppEditor(t *testing.T) {
	r, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	app := store.ExternalApp{ClientID: "ext_fixture", Name: "<server>", SubjectSource: "app", ClientType: "confidential", ConsentPolicy: "first", AllowedUserIDs: []int64{17}, SecretHash: "private-bcrypt-hash"}
	ctx := map[string]any{"app": app, "users": []store.User{{ID: 17, Username: "reader"}}, "user": store.User{Role: "admin"}, "csrf_token": "proof", "section": "apps", "action": "/apps/ext_fixture"}
	if err = r.Render(page, 200, "external-app.html", ctx); err != nil {
		t.Fatal(err)
	}
	body := page.Body.String()
	for _, part := range []string{`href="/apps" aria-current="page"`, `name="subject_source" disabled`, `name="allowed_user" value="17" checked`, "&lt;server&gt;", `action="/apps/ext_fixture/rotate"`, `name="csrf_token" value="proof"`} {
		if !strings.Contains(body, part) {
			t.Errorf("missing %q", part)
		}
	}
	if strings.Contains(body, app.SecretHash) || strings.Contains(body, "<server>") {
		t.Fatal("editor leaked a secret or unescaped name")
	}
}

func TestExternalAppMemberList(t *testing.T) {
	r, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	apps := []store.ExternalApp{
		{ClientID: "ext_ready", Name: "家庭照片", InitiateLoginURI: "https://rp.example/start"},
		{ClientID: "ext_native", Name: "笔记"},
	}
	err = r.Render(page, 200, "external-apps.html", map[string]any{"user": store.User{Role: "user"}, "section": "apps", "apps": apps, "eligible": map[string]bool{"ext_ready": true, "ext_native": true}})
	if err != nil {
		t.Fatal(err)
	}
	body := page.Body.String()
	for _, want := range []string{`href="/apps" aria-current="page"`, "/apps/ext_ready/launch", "请从应用发起登录"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, private := range []string{"/apps/new", "/delete", "指定用户", "客户端类型", "/apps/ext_native/launch"} {
		if strings.Contains(body, private) {
			t.Errorf("unexpected %q in user portal", private)
		}
	}
}
