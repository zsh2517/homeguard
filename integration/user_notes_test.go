package integration

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAdminUserNotes(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	origin, _ := startServer(t, exe, false)
	admin, user := browser(t), browser(t)
	request(t, admin, "POST", origin+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	name := "notes-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	password := "fixture-" + name
	marker := "private-" + name
	type managed struct {
		ID   int64   `json:"id"`
		Note *string `json:"admin_note"`
	}
	checkNote := func(res response, want string) int64 {
		t.Helper()
		var got managed
		if err := json.Unmarshal(res.body, &got); err != nil || got.ID == 0 || got.Note == nil || *got.Note != want {
			t.Fatalf("unexpected managed account or note: %v", err)
		}
		return got.ID
	}
	id := checkNote(request(t, admin, "POST", origin+"/api/users", map[string]string{
		"username": name, "password": password, "admin_note": marker,
	}, 201), marker)
	api := fmt.Sprintf("%s/api/users/%d", origin, id)
	edit := fmt.Sprintf("%s/users/%d", origin, id)
	t.Cleanup(func() { request(t, admin, "DELETE", api, nil, 204) })

	checkPrivate := func(res response) {
		t.Helper()
		if bytes.Contains(res.body, []byte(marker)) || bytes.Contains(res.body, []byte("admin_note")) {
			t.Fatalf("administrator note exposed at %s", res.url.Path)
		}
	}
	checkPrivate(request(t, user, "POST", origin+"/api/login", map[string]string{"username": name, "password": password}, 200))
	checkPrivate(request(t, user, "GET", origin+"/api/me", nil, 200))
	checkPrivate(request(t, user, "GET", origin+"/api/users", nil, 403))
	checkPrivate(request(t, user, "GET", edit+"/edit", nil, 403))
	checkPrivate(request(t, user, "PUT", api, map[string]string{"username": name, "admin_note": "overwrite"}, 403))
	profile := request(t, user, "GET", origin+"/profile", nil, 200)
	checkPrivate(profile)
	checkPrivate(submitForm(t, user, profile, origin+"/profile", url.Values{
		"nickname": {"用户"}, "emails": {""}, "primary_email": {""}, "admin_note": {"overwrite"},
	}))
	// Old clients omit the field. Only an explicit empty string clears it.
	checkNote(request(t, admin, "PUT", api, map[string]string{"username": name}, 200), marker)
	editor := request(t, admin, "GET", edit+"/edit", nil, 200)
	if !bytes.Contains(editor.body, []byte(marker)) {
		t.Fatal("editor missing note")
	}
	list := submitForm(t, admin, editor, edit, url.Values{
		"username": {name}, "role": {"user"}, "enabled": {"on"}, "admin_note": {"  " + marker + "\r\n新备注  "},
	})
	if !bytes.Contains(list.body, []byte(marker+"\n新备注")) {
		t.Fatal("note not updated in user list")
	}
	request(t, admin, "PUT", api, map[string]string{"username": name, "admin_note": strings.Repeat("字", 501)}, 400)
	var users []managed
	if err := json.Unmarshal(request(t, admin, "GET", origin+"/api/users", nil, 200).body, &users); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range users {
		if u.ID == id && u.Note != nil && *u.Note == marker+"\n新备注" {
			found = true
		}
	}
	if !found {
		t.Fatal("admin API missing note after invalid update")
	}
	checkNote(request(t, admin, "PUT", api, map[string]string{"username": name, "admin_note": ""}, 200), "")
	if bytes.Contains(request(t, admin, "GET", edit+"/edit", nil, 200).body, []byte(marker)) {
		t.Fatal("note not cleared")
	}
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var leaked bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT FROM audit_events WHERE target_id=$1 AND strpos(settings_summary,$2)>0)`, id, marker).Scan(&leaked); err != nil || leaked {
		t.Fatalf("private note in management audit: %t, %v", leaked, err)
	}
}
