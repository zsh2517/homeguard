package integration

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSiteIdentityHeaderEditor(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("requires a migrated gateway test database")
	}
	control, _ := startServer(t, exe, false)
	admin, member := browser(t), browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	user := account{Username: "headers-" + tag, Password: "member-" + tag, Role: "user", Enabled: true}
	var savedUser account
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/users", user, 201).body, &savedUser); err != nil || savedUser.ID == 0 {
		t.Fatal("could not create ordinary user")
	}
	t.Cleanup(func() { request(t, admin, "DELETE", fmt.Sprintf("%s/api/users/%d", control, savedUser.ID), nil, 204) })
	request(t, member, "POST", control+"/api/login", map[string]string{"username": user.Username, "password": user.Password}, 200)
	domain := "headers-ui-" + tag + ".test"
	input := site{Name: tag, PublicURL: "http://" + domain, UpstreamURL: control, Policy: "public", Enabled: true}
	var savedSite site
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", input, 201).body, &savedSite); err != nil || savedSite.ID == 0 {
		t.Fatal("could not create test site")
	}
	path := fmt.Sprintf("/sites/%d", savedSite.ID)
	t.Cleanup(func() { request(t, admin, "DELETE", control+"/api"+path, nil, 204) })
	edit, reveal := control+path+"/edit", control+path+"/identity-key/reveal"
	editor := request(t, admin, "GET", edit, nil, 200)
	for _, name := range []string{"UID", "USERNAME", "EMAIL", "PASSWORD-ID", "PASSWORD-NAME", "PASSWORD", "DATA"} {
		if !bytes.Contains(editor.body, []byte(`value="X-HOMEGUARD-`+name+`"`)) {
			t.Fatalf("missing default field %s", name)
		}
	}
	var rawKey [32]byte
	rand.Read(rawKey[:])
	key := base64.RawURLEncoding.EncodeToString(rawKey[:])
	form := url.Values{"name": {tag}, "visibility": {"public"}, "enabled": {"on"}, "upstream_url": {control}, "public_url": {input.PublicURL},
		"identity_headers_present": {"1"}, "identity_headers_enabled": {"on"}, "identity_uid_enabled": {"on"}, "identity_uid_name": {"X-Demo-UID"}, "identity_header_key": {key}}
	if page := submitForm(t, admin, editor, control+path, form); page.url.Path != "/sites" {
		t.Fatal("saving the site did not return to the list")
	}
	editor = request(t, admin, "GET", edit, nil, 200)
	for _, text := range []string{`value="X-Demo-UID"`, `title="显示密钥"`, `aria-label="复制密钥"`, `action="` + path + `/identity-key/reveal"`} {
		if !strings.Contains(string(editor.body), text) {
			t.Fatalf("editor missing %s", text)
		}
	}
	if bytes.Contains(editor.body, []byte(key)) {
		t.Fatal("initial editor disclosed key")
	}
	form.Set("identity_header_key", "")
	form.Set("identity_uid_name", "Host")
	errPage := request(t, admin, "POST", control+path, form, 400)
	if !bytes.Contains(errPage.body, []byte("显示密钥")) || bytes.Contains(errPage.body, []byte(key)) {
		t.Fatal("invalid setting lost or disclosed stored key")
	}
	request(t, admin, "POST", reveal, url.Values{}, 403)
	memberPage := request(t, member, "GET", control+"/profile", nil, 200)
	forbidden := request(t, member, "POST", reveal, url.Values{"csrf_token": {formValue(t, memberPage, "csrf_token")}}, 403)
	if bytes.Contains(forbidden.body, []byte(key)) {
		t.Fatal("non-administrator received key")
	}
	legacy := url.Values{"name": {tag}, "visibility": {"public"}, "enabled": {"on"}, "upstream_url": {control}, "public_url": {input.PublicURL}}
	submitForm(t, admin, editor, control+path, legacy)
	for _, action := range []string{"reveal", "copy"} {
		res := submitForm(t, admin, editor, reveal, url.Values{"credential_action": {action}})
		if !bytes.Contains(res.body, []byte(key)) {
			t.Fatalf("authorized %s did not return the saved key", action)
		}
		q := url.Values{"kind": {"management"}, "site": {domain}, "result": {"success"}, "operation": {"site.identity_key." + action}}
		events := request(t, admin, "GET", control+"/audit?"+q.Encode(), nil, 200)
		if !bytes.Contains(events.body, []byte("<td>"+domain+"<span")) || bytes.Contains(events.body, []byte(key)) {
			t.Fatalf("missing or unsafe %s audit record", action)
		}
	}
	form.Set("identity_uid_name", "X-Demo-UID")
	form.Set("clear_identity_header_key", "on")
	submitForm(t, admin, editor, control+path, form)
	request(t, admin, "POST", reveal, url.Values{"csrf_token": {formValue(t, editor, "csrf_token")}}, 404)
}
