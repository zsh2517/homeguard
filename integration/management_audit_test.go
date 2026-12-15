package integration

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestManagementAudit(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	control, port := startServer(t, exe, false)
	admin, ordinary, guest := browser(t), browser(t), browser(t)
	var owner account
	login := map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/login", login, 200).body, &owner); err != nil || owner.ID == 0 {
		t.Fatal("missing administrator")
	}
	if os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") == "1" {
		// Only a fresh CI database is guaranteed to have bootstrapped after this migration.
		repeat := exec.Command(exe, "bootstrap-admin", "admin")
		repeat.Env = append(os.Environ(), "GATEWAY_BOOTSTRAP_PASSWORD="+login["password"])
		if err := repeat.Run(); err != nil {
			t.Fatal(err)
		}
		var bootstrap int
		err := db.QueryRow(`SELECT count(*) FROM audit_events WHERE kind='management' AND operation='user.bootstrap'
			AND method='cli' AND result='success' AND target_id=$1 AND target_name='admin'`, owner.ID).Scan(&bootstrap)
		if err != nil || bootstrap != 1 {
			t.Fatalf("expected one bootstrap event after a repeat invocation: %d, %v", bootstrap, err)
		}
	}

	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	username := "operator-" + tag
	userSecret, siteSecret := "account-secret-"+tag, "site-secret-"+tag
	var u account
	input := account{Username: username, Role: "user", Enabled: true, Password: userSecret}
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/users", input, 201).body, &u); err != nil || u.ID == 0 {
		t.Fatal("missing user fixture")
	}
	userURL := fmt.Sprintf("%s/api/users/%d", control, u.ID)
	userDeleted := false
	t.Cleanup(func() {
		if !userDeleted {
			request(t, admin, "DELETE", userURL, nil, 204)
		}
	})
	request(t, admin, "PUT", userURL, u, 200)
	request(t, ordinary, "POST", control+"/api/login", map[string]string{"username": username, "password": userSecret}, 200)

	domain := "audit-admin-" + tag + ".test"
	origin := fmt.Sprintf("http://%s:%d", domain, port)
	siteInput := map[string]any{"name": tag, "public_url": origin, "upstream_url": control, "enabled": true,
		"policy": "allowlist", "user_auth": false, "password_auth": true}
	var s site
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", siteInput, 201).body, &s); err != nil || s.ID == 0 {
		t.Fatal("missing site fixture")
	}
	sitePath := fmt.Sprintf("/sites/%d", s.ID)
	siteAPI := control + "/api" + sitePath
	siteDeleted := false
	t.Cleanup(func() {
		if !siteDeleted {
			request(t, admin, "DELETE", siteAPI, nil, 204)
		}
	})
	siteName := "renamed-" + tag
	siteInput["name"] = siteName
	siteInput["user_auth"] = true
	siteInput["allowed_user_ids"] = []int64{u.ID}
	request(t, admin, "PUT", siteAPI, siteInput, 200)
	request(t, ordinary, "DELETE", siteAPI, nil, 403)
	request(t, guest, "DELETE", siteAPI, nil, 401)
	editor := request(t, admin, "GET", control+sitePath+"/edit", nil, 200)
	editor = submitForm(t, admin, editor, control+sitePath+"/passwords", url.Values{"name": {"guest access"}, "password": {siteSecret}})
	passwordPath := sitePasswordAction(t, sitePath, editor)
	passwordID, err := strconv.ParseInt(passwordPath[strings.LastIndexByte(passwordPath, '/')+1:], 10, 64)
	if err != nil || passwordID == 0 {
		t.Fatal("missing password fixture")
	}
	passwordName := "temporary guest access"
	editor = submitForm(t, admin, editor, control+passwordPath, url.Values{"name": {passwordName}, "enabled": {"on"}, "expires_at": {"2099-03-04T12:30"}})
	for _, mode := range []string{"reveal", "copy"} {
		page := submitForm(t, admin, editor, control+passwordPath+"/reveal", url.Values{"credential_action": {mode}})
		if !strings.Contains(string(page.body), siteSecret) {
			t.Fatalf("administrator could not %s password", mode)
		}
	}
	gate := request(t, guest, "GET", origin+"/healthz", nil, 200)
	request(t, guest, "POST", origin+"/_gateway/login", url.Values{"password": {siteSecret}, "return": {"/healthz"}, "csrf_token": {formValue(t, gate, "csrf_token")}}, 200)

	request(t, admin, "DELETE", siteAPI, nil, 204)
	siteDeleted = true
	request(t, admin, "DELETE", userURL, nil, 204)
	userDeleted = true
	// Both the site and credential are archived when the administrator opens this historical entry.
	auditURL := control + "/audit?kind=site_password&result=success&site=" + domain
	history := request(t, admin, "GET", auditURL, nil, 200)
	auditID := formValue(t, history, "audit_id")
	for _, mode := range []string{"reveal", "copy"} {
		page := submitForm(t, admin, history, auditURL, url.Values{"audit_id": {auditID}, "credential_action": {mode}})
		if !strings.Contains(string(page.body), siteSecret) {
			t.Fatalf("administrator could not %s historical credential", mode)
		}
	}

	type event struct {
		operation, method, result, actor, target, site, reason string
		actorID, targetID, siteID                              int64
	}
	want := []event{
		{"user.create", "api", "success", "admin", username, "", "", owner.ID, u.ID, 0},
		{"user.update", "api", "success", "admin", username, "", "", owner.ID, u.ID, 0},
		{"site.create", "api", "success", "admin", tag, domain, "", owner.ID, s.ID, s.ID},
		{"site.update", "api", "success", "admin", siteName, domain, "", owner.ID, s.ID, s.ID},
		{"site.delete", "api", "failure", username, "", domain, "admin_required", u.ID, s.ID, s.ID},
		{"site.delete", "api", "failure", "", "", domain, "login_required", 0, s.ID, s.ID},
		{"password.create", "console", "success", "admin", "guest access", domain, "", owner.ID, passwordID, s.ID},
		{"password.update", "console", "success", "admin", passwordName, domain, "", owner.ID, passwordID, s.ID},
		{"password.reveal", "console", "success", "admin", passwordName, domain, "", owner.ID, passwordID, s.ID},
		{"password.copy", "console", "success", "admin", passwordName, domain, "", owner.ID, passwordID, s.ID},
		{"site.delete", "api", "success", "admin", siteName, domain, "", owner.ID, s.ID, s.ID},
		{"user.delete", "api", "success", "admin", username, "", "", owner.ID, u.ID, 0},
		{"audit.reveal", "console", "success", "admin", passwordName, domain, "", owner.ID, passwordID, s.ID},
		{"audit.copy", "console", "success", "admin", passwordName, domain, "", owner.ID, passwordID, s.ID},
	}
	settings := map[string]string{
		"user.create":     "role=user enabled=true password_set=true user_group_ids=[]",
		"user.update":     "role=user enabled=true password_set=false user_group_ids=[]",
		"site.create":     "enabled=true policy=allowlist user_auth=false password_auth=true allowed_user_ids=[] upstream_host_mode=upstream access_log_mode=off node_ids=[1] site_group_id=0 allowed_user_group_ids=[] request_log_mode=basic",
		"site.update":     fmt.Sprintf("enabled=true policy=allowlist user_auth=true password_auth=true allowed_user_ids=[%d] upstream_host_mode=upstream access_log_mode=off node_ids=[1] site_group_id=0 allowed_user_group_ids=[] request_log_mode=basic", u.ID),
		"password.create": "enabled=true expires_at=none",
		"password.update": "enabled=true expires_at=2099-03-04T04:30:00Z",
	}
	rows, err := db.Query(`SELECT operation,method,result,username,target_name,site_domain,reason,
		COALESCE(actor_id,0),target_id,COALESCE(site_id,0),settings_summary FROM audit_events
		WHERE kind='management' AND (site_id=$1 OR (operation LIKE 'user.%' AND target_id=$2)) ORDER BY id`, s.ID, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var got event
		var summary string
		if err := rows.Scan(&got.operation, &got.method, &got.result, &got.actor, &got.target, &got.site, &got.reason, &got.actorID, &got.targetID, &got.siteID, &summary); err != nil {
			t.Fatal(err)
		}
		if i >= len(want) || got != want[i] {
			t.Errorf("unexpected management event %d: %+v", i, got)
		}
		if summary != settings[got.operation] {
			t.Errorf("incorrect settings summary for %s", got.operation)
		}
		i++
	}
	if err := rows.Err(); err != nil || i != len(want) {
		t.Fatalf("got %d management events, expected %d: %v", i, len(want), err)
	}
	var accesses, leaks int
	err = db.QueryRow(`SELECT count(*) FILTER (WHERE kind='site_access' AND site_id=$1),
		count(*) FILTER (WHERE strpos(row_to_json(a)::text,$2)>0 OR strpos(row_to_json(a)::text,$3)>0)
		FROM audit_events a WHERE site_id=$1 OR (operation LIKE 'user.%' AND target_id=$4) OR username=$5`,
		s.ID, userSecret, siteSecret, u.ID, username).Scan(&accesses, &leaks)
	if err != nil || accesses != 0 || leaks != 0 {
		t.Fatalf("access events with logging off: %d, credentials in audit records: %d, error: %v", accesses, leaks, err)
	}
}
