package integration

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRegistrationAndInvitations(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("uses the disposable CI database to exercise global public registration settings")
	}
	origin, _ := startServer(t, exe, false)
	admin, guest := browser(t), browser(t)
	request(t, admin, "POST", origin+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	adminPage := request(t, admin, "GET", origin+"/system/registration", nil, 200)
	adminCSRF := formValue(t, adminPage, "csrf_token")
	if !bytes.Contains(adminPage.body, []byte(`value="closed" checked`)) {
		t.Fatal("new deployment must default to closed registration")
	}
	publicPage := request(t, guest, "GET", origin+"/register", nil, 200)
	csrf := formValue(t, publicPage, "csrf_token")
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "reg-" + tag
	password := "registration-" + tag
	signup := func(username, email, invite string) url.Values {
		return url.Values{"csrf_token": {csrf}, "username": {username}, "password": {password}, "email": {email}, "invite": {invite}, "role": {"admin"}}
	}
	setMode := func(mode, domains string, want int) {
		t.Helper()
		request(t, admin, "POST", origin+"/system/registration", url.Values{"csrf_token": {adminCSRF}, "mode": {mode}, "domains": {domains}}, want)
	}
	t.Cleanup(func() { setMode("closed", "", 200) })
	request(t, guest, "POST", origin+"/register", signup(name, "", ""), 403)
	setMode("domains", "", 400)
	setMode("domains", "@Example.COM\nlab.test", 200)
	closed := request(t, admin, "POST", origin+"/system/registration", url.Values{"csrf_token": {adminCSRF}, "mode": {"closed"}}, 200)
	if !bytes.Contains(closed.body, []byte("example.com")) || !bytes.Contains(closed.body, []byte("lab.test")) {
		t.Fatal("changing registration mode discarded the hidden domain list")
	}
	setMode("domains", "@Example.COM\nlab.test", 200)
	for _, email := range []string{"", "u@evil-example.com", "u@sub.example.com"} {
		request(t, guest, "POST", origin+"/register", signup(name, email, ""), 403)
	}
	form := signup(name, name+"@EXAMPLE.COM", "")
	form.Set("nickname", "注册昵称")
	form.Set("continue", "/oidc/authorize?client_id=123")
	success := request(t, guest, "POST", origin+"/register", form, 200)
	if success.url.Path != "/login" || success.url.Query().Get("continue") != "/oidc/authorize?client_id=123" {
		t.Fatal("registration lost the local login continuation")
	}
	request(t, guest, "GET", origin+"/api/me", nil, 401)
	request(t, guest, "POST", origin+"/api/login", map[string]string{"username": name, "password": password}, 200)
	me := request(t, guest, "GET", origin+"/api/me", nil, 200)
	if !bytes.Contains(me.body, []byte(`"role":"user"`)) || !bytes.Contains(me.body, []byte(`"nickname":"注册昵称"`)) || !bytes.Contains(me.body, []byte(`"primary_email":"`+name+`@example.com"`)) {
		t.Fatal("registration created the wrong role, nickname or primary email")
	}
	request(t, guest, "GET", origin+"/system/invitations", nil, 403)
	request(t, guest, "POST", origin+"/system/registration", url.Values{"csrf_token": {csrf}, "mode": {"open"}}, 403)
	request(t, guest, "POST", origin+"/api/logout", map[string]string{}, 204)
	setMode("open", "", 200)
	request(t, guest, "POST", origin+"/register", signup(name+"-open", "", ""), 200)
	request(t, guest, "POST", origin+"/register", signup(name+"-wrong", "", "a-bad-code"), 403)
	setMode("closed", "", 200)
	create := func() (string, int64) {
		t.Helper()
		page := request(t, admin, "POST", origin+"/system/invitations", url.Values{"csrf_token": {adminCSRF}}, 201)
		match := regexp.MustCompile(regexp.QuoteMeta(origin) + `/register\?invite=([a-zA-Z0-9]+)`).FindSubmatch(page.body)
		if match == nil {
			t.Fatal("missing generated invitation link")
		}
		code := string(match[1])
		var id int64
		var seconds float64
		if err := db.QueryRow("SELECT id,extract(epoch from expires_at-created_at)::float8 FROM registration_invites ORDER BY id DESC LIMIT 1").Scan(&id, &seconds); err != nil || seconds < 604790 || seconds > 604810 {
			t.Fatalf("invite lifetime = %.1fs; error %v", seconds, err)
		}
		return code, id
	}
	first, id := create()
	invitePath := fmt.Sprintf("%s/system/invitations/%d", origin, id)
	revealURL := invitePath + "/reveal"
	list := request(t, admin, "GET", origin+"/system/invitations", nil, 200)
	if bytes.Contains(list.body, []byte(first)) || !bytes.Contains(list.body, []byte("data-copy-link")) {
		t.Fatal("invitation list must mask codes and offer copy actions")
	}
	var cipher []byte
	if err := db.QueryRow("SELECT token_cipher FROM registration_invites WHERE id=$1", id).Scan(&cipher); err != nil || len(cipher) == 0 || bytes.Contains(cipher, []byte(first)) {
		t.Fatal("missing encrypted invitation")
	}
	copyCredential(t, admin, revealURL, "", "", 403, first)
	readCredential(t, admin, revealURL, adminCSRF, "", "reveal", 200, first)
	copyCredential(t, admin, revealURL, adminCSRF, "", 200, first)
	readCredential(t, admin, revealURL, adminCSRF, "", "copy_link", 200, origin+"/register?invite="+first)
	var operations int
	var leaked bool
	if err := db.QueryRow(`SELECT count(DISTINCT operation),bool_or(strpos(row_to_json(e)::text,$2)>0)
		FROM audit_events e WHERE target_id=$1 AND result='success'
		AND operation IN ('invitation.reveal','invitation.copy','invitation.copy_link')`, id, first).Scan(&operations, &leaked); err != nil || operations != 3 || leaked {
		t.Fatal("invitation management audit is incomplete or contains the invitation code")
	}
	// Pre-upgrade invitations have only a digest, but can still be redeemed.
	legacy := name + "-old-invite"
	var legacyID int64
	if err := db.QueryRow("INSERT INTO registration_invites(token_hash) VALUES($1) RETURNING id", fmt.Sprintf("%x", sha256.Sum256([]byte(legacy)))).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	copyCredential(t, admin, fmt.Sprintf("%s/system/invitations/%d/reveal", origin, legacyID), adminCSRF, "", 409, legacy)
	request(t, guest, "POST", origin+"/register", signup(name+"-legacy", "", legacy), 200)
	request(t, admin, "POST", invitePath+"/expiry", url.Values{"csrf_token": {adminCSRF}, "expires_at": {"2001-01-01T09:00"}}, 400)
	request(t, admin, "POST", invitePath+"/expiry", url.Values{"csrf_token": {adminCSRF}, "expires_at": {time.Now().Add(30 * 24 * time.Hour).UTC().Format("2006-01-02T15:04")}}, 200)
	request(t, admin, "POST", invitePath+"/disable", url.Values{"csrf_token": {adminCSRF}}, 200)
	request(t, guest, "POST", origin+"/register", signup(name+"-inactive", "", first), 403)
	second, id := create()
	// An unsuccessful account creation must leave the invitation usable.
	conflict := signup(name, "", second)
	conflict.Set("password", "different-password")
	request(t, guest, "POST", origin+"/register", conflict, 409)
	request(t, guest, "POST", origin+"/register", signup(name+"-collision", name+"@example.com", second), 409)
	var leftovers int
	if err := db.QueryRow("SELECT count(*) FROM users WHERE username=$1", name+"-collision").Scan(&leftovers); err != nil || leftovers != 0 {
		t.Fatal("failed email registration left a partial account")
	}
	checkOwner := browser(t)
	request(t, checkOwner, "POST", origin+"/api/login", map[string]string{"username": name, "password": "different-password"}, 401)
	request(t, checkOwner, "POST", origin+"/api/login", map[string]string{"username": name, "password": password}, 200)
	profile := request(t, checkOwner, "GET", origin+"/profile", nil, 200)
	copyCredential(t, checkOwner, revealURL, formValue(t, profile, "csrf_token"), "", 403, first)
	request(t, checkOwner, "GET", origin+"/system/sessions", nil, 403)
	request(t, checkOwner, "POST", origin+"/system/sessions", url.Values{"csrf_token": {formValue(t, profile, "csrf_token")}}, 403)
	if !bytes.Contains(request(t, checkOwner, "GET", origin+"/api/me", nil, 200).body, []byte(name+"@example.com")) {
		t.Fatal("rejected registration changed the existing account's email")
	}
	if err := db.QueryRow("SELECT count(*) FROM user_external_providers p JOIN users u ON u.id=p.user_id WHERE u.username=$1", name).Scan(&leftovers); err != nil || leftovers != 0 {
		t.Fatal("sign-up implicitly opted into external login")
	}
	linked := request(t, guest, "GET", origin+"/register?invite="+second, nil, 200)
	if !bytes.Contains(linked.body, []byte(`name="invite" autocomplete="off" value="`+second)) {
		t.Fatal("invitation link did not prefill the code")
	}
	candidates := []string{name + "-a", name + "-b"}
	results := make(chan int, len(candidates))
	for _, username := range candidates {
		go func() {
			resp, err := guest.PostForm(origin+"/register", signup(username, "", second))
			if err != nil {
				results <- 0
				return
			}
			resp.Body.Close()
			results <- resp.StatusCode
		}()
	}
	codes := []int{<-results, <-results}
	slices.Sort(codes)
	if !slices.Equal(codes, []int{200, 403}) {
		t.Fatalf("concurrent invite redemption returned %v", codes)
	}
	var usedBy int64
	var winner string
	if err := db.QueryRow("SELECT u.id,u.username FROM registration_invites i JOIN users u ON u.id=i.used_by WHERE i.id=$1 AND i.used_at IS NOT NULL", id).Scan(&usedBy, &winner); err != nil || !slices.Contains(candidates, winner) {
		t.Fatal("missing invitation redemption")
	}
	request(t, admin, "POST", fmt.Sprintf("%s/system/invitations/%d/disable", origin, id), url.Values{"csrf_token": {adminCSRF}}, 409)
	// Expired, unused invitations may be extended.
	expired, expID := create()
	if _, err := db.Exec("UPDATE registration_invites SET expires_at=now()-interval '1 minute' WHERE id=$1", expID); err != nil {
		t.Fatal(err)
	}
	request(t, guest, "POST", origin+"/register", signup(name+"-late", "", expired), 403)
	request(t, admin, "POST", fmt.Sprintf("%s/system/invitations/%d/expiry", origin, expID), url.Values{"csrf_token": {adminCSRF}, "expires_at": {time.Now().Add(48 * time.Hour).UTC().Format("2006-01-02T15:04")}}, 200)
	setMode("domains", "example.com", 200)
	request(t, guest, "POST", origin+"/register", signup(name+"-extended", name+"@outside.test", expired), 200)
	result := request(t, admin, "GET", origin+"/audit?kind=management&operation=invitation.create", nil, 200)
	if strings.Contains(string(result.body), second) {
		t.Fatal("invite token leaked in administrative audit")
	}
	result = request(t, admin, "GET", origin+"/audit?kind=registration&method=invitation&username="+winner, nil, 200)
	if !bytes.Contains(result.body, []byte(winner)) {
		t.Fatal("registration missing from audit")
	}
	for _, registered := range []string{name, name + "-open", name + "-legacy", winner, name + "-extended"} {
		var id int64
		if err := db.QueryRow("SELECT id FROM users WHERE username=$1 AND deleted_at IS NULL", registered).Scan(&id); err != nil {
			t.Fatal(err)
		}
		request(t, admin, http.MethodDelete, fmt.Sprintf("%s/api/users/%d", origin, id), nil, 204)
	}
}
