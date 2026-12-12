package integration

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProfileEmails(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	origin, _ := startServer(t, exe, false)
	admin, user := browser(t), browser(t)
	request(t, admin, "POST", origin+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	one, two := tag+"-1@example.com", tag+"-2@example.com"
	reserved := tag + "-reserved@example.com"
	password := "fixture-" + tag
	create := func(name string, emails []string) (int64, string) {
		t.Helper()
		input := map[string]any{"username": name, "password": password, "emails": emails}
		var u account
		if err := json.Unmarshal(request(t, admin, "POST", origin+"/api/users", input, 201).body, &u); err != nil || u.ID == 0 {
			t.Fatalf("create email fixture: %v", err)
		}
		return u.ID, fmt.Sprintf("%s/api/users/%d", origin, u.ID)
	}
	id, apiURL := create("mail-"+tag, []string{strings.ToUpper(one), two})
	deleted := false
	t.Cleanup(func() {
		if !deleted {
			request(t, admin, "DELETE", apiURL, nil, 204)
		}
	})
	_, reservedURL := create("mail-other-"+tag, []string{reserved})
	t.Cleanup(func() { request(t, admin, "DELETE", reservedURL, nil, 204) })

	username := "mail-" + tag
	request(t, user, "POST", origin+"/api/login", map[string]string{"username": username, "password": password}, 200)
	checkEmails := func(client *http.Client, emails ...string) {
		t.Helper()
		var me struct{ Emails []string }
		if err := json.Unmarshal(request(t, client, "GET", origin+"/api/me", nil, 200).body, &me); err != nil || !slices.Equal(me.Emails, emails) {
			t.Fatalf("account email list = %q, expected %q, error %v", me.Emails, emails, err)
		}
	}
	checkEmails(user, one, two)
	// A legacy update which omits emails preserves the addresses.
	request(t, admin, "PUT", apiURL, map[string]any{"username": username, "enabled": true, "role": "user"}, 200)
	checkEmails(user, one, two)
	page := request(t, user, "GET", origin+"/profile", nil, 200)
	if !bytes.Contains(page.body, []byte(two)) || bytes.Contains(page.body, []byte(reserved)) {
		t.Fatal("profile showed the wrong mailboxes")
	}
	csrf := formValue(t, page, "csrf_token")
	request(t, user, "POST", origin+"/profile/emails", url.Values{"emails": {""}}, 403)
	request(t, user, "PUT", reservedURL, map[string]any{"username": username, "emails": []string{}}, 403)
	for _, tc := range []struct {
		input  string
		status int
	}{{"not-a-mailbox", 400}, {one + "\n" + strings.ToUpper(reserved), 409}} {
		failed := request(t, user, "POST", origin+"/profile/emails", url.Values{"csrf_token": {csrf}, "emails": {tc.input}}, tc.status)
		if !bytes.Contains(failed.body, []byte(tc.input)) {
			t.Fatal("unsaved email input was lost")
		}
		checkEmails(user, one, two)
	}
	submitForm(t, user, page, origin+"/profile/emails", url.Values{"emails": {"  " + two + "\r\n" + strings.ToUpper(two) + "\n"}})
	checkEmails(user, two)

	formURL := fmt.Sprintf("%s/users/%d", origin, id)
	editor := request(t, admin, "GET", formURL+"/edit", nil, 200)
	if !bytes.Contains(editor.body, []byte(two)) {
		t.Fatal("admin editor omitted the current email")
	}
	submitForm(t, admin, editor, formURL, url.Values{"username": {username}, "role": {"user"}, "enabled": {"on"}, "emails": {one + "\n" + two}})
	checkEmails(user, one, two)
	request(t, admin, "DELETE", apiURL, nil, 204)
	deleted = true
	request(t, user, "GET", origin+"/api/me", nil, 401)
	// The archived rows remain available for history. The addresses can be reassigned.
	request(t, admin, "PUT", reservedURL, map[string]any{"username": "mail-other-" + tag, "emails": []string{one, two}}, 200)
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var archives, saved int
	err = db.QueryRow(`SELECT (SELECT count(*) FROM user_emails WHERE user_id=$1 AND deleted_at IS NOT NULL),
		(SELECT count(*) FROM audit_events WHERE operation='user.emails' AND actor_id=$1 AND target_id=$1 AND result='success')`, id).Scan(&archives, &saved)
	if err != nil || archives != 3 || saved != 1 {
		t.Fatalf("archived emails=%d successful self-edit audits=%d: %v", archives, saved, err)
	}
}

func TestAccountProfileAndStableUsername(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	origin, _ := startServer(t, exe, false)
	admin, user := browser(t), browser(t)
	request(t, admin, "POST", origin+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	name := "profile-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	secondary, primary := "a-"+name+"@example.com", "z-"+name+"@example.com"
	password := "fixture-" + name
	var u account
	response := request(t, admin, "POST", origin+"/api/users", map[string]any{
		"username": name, "nickname": "网关用户", "password": password, "primary_email": strings.ToUpper(primary), "emails": []string{secondary},
	}, 201)
	if err := json.Unmarshal(response.body, &u); err != nil || u.ID == 0 {
		t.Fatalf("created profile: %s", response.body)
	}
	apiURL := fmt.Sprintf("%s/api/users/%d", origin, u.ID)
	t.Cleanup(func() { request(t, admin, "DELETE", apiURL, nil, 204) })
	request(t, user, "POST", origin+"/api/login", map[string]string{"username": name, "password": password}, 200)
	check := func(nickname, main string, emails ...string) {
		t.Helper()
		var me struct {
			Username string
			Nickname string
			Primary  string `json:"primary_email"`
			Emails   []string
		}
		body := request(t, user, "GET", origin+"/api/me", nil, 200).body
		if err := json.Unmarshal(body, &me); err != nil || me.Username != name || me.Nickname != nickname || me.Primary != main || !slices.Equal(me.Emails, emails) {
			t.Fatalf("unexpected profile %s: %v", body, err)
		}
	}
	check("网关用户", primary, secondary, primary)
	request(t, admin, "PUT", apiURL, map[string]any{"username": name, "emails": []string{secondary, primary}}, 200)
	check("网关用户", primary, secondary, primary)
	request(t, admin, "PUT", apiURL, map[string]any{"username": name + "new", "nickname": "wrong"}, 400)
	check("网关用户", primary, secondary, primary)

	page := request(t, user, "GET", origin+"/profile", nil, 200)
	csrf := formValue(t, page, "csrf_token")
	incomplete := url.Values{"csrf_token": {csrf}, "nickname": {"未保存"}, "primary_email": {primary}}
	request(t, user, "POST", origin+"/profile", incomplete, 400)
	incomplete.Set("emails", "not-an-address")
	failed := request(t, user, "POST", origin+"/profile", incomplete, 400)
	if !bytes.Contains(failed.body, []byte("未保存")) || !bytes.Contains(failed.body, []byte("not-an-address")) {
		t.Fatal("profile form lost the submitted values after email validation")
	}
	check("网关用户", primary, secondary, primary)
	updated := submitForm(t, user, page, origin+"/profile", url.Values{
		"nickname": {"已保存昵称"}, "primary_email": {secondary}, "emails": {primary},
	})
	if !bytes.Contains(updated.body, []byte("个人资料已保存")) {
		t.Fatal("profile completion missing")
	}
	check("已保存昵称", secondary, secondary, primary)
	// Both pre-upgrade forms still work.
	submitForm(t, user, page, origin+"/profile/nickname", url.Values{"nickname": {"另一个昵称"}})
	submitForm(t, user, page, origin+"/profile/emails", url.Values{"primary_email": {secondary}, "emails": {primary}})
	check("另一个昵称", secondary, secondary, primary)
	request(t, user, "POST", origin+"/profile/emails", url.Values{"csrf_token": {formValue(t, page, "csrf_token")}, "primary_email": {""}, "emails": {primary}}, 400)
	check("另一个昵称", secondary, secondary, primary)
	request(t, admin, "PUT", apiURL, map[string]any{"username": name, "emails": []string{primary}}, 200)
	check("另一个昵称", primary, primary)
	request(t, admin, "PUT", apiURL, map[string]any{"username": name, "nickname": "", "primary_email": "", "emails": []string{}}, 200)
	check("", "")
}
