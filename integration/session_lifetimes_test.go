package integration

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"
)

// A regular cookie jar drops MaxAge after processing each response. Capture it
// on the response that issues the cookie, including intermediate redirects.
type sessionJar struct {
	http.CookieJar
	controlAge, siteAge int
	controlID, siteID   string
}

func (jar *sessionJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	jar.CookieJar.SetCookies(u, cookies)
	for _, cookie := range cookies {
		switch cookie.Name {
		case "gw_control":
			jar.controlAge = cookie.MaxAge
			jar.controlID = fmt.Sprintf("%x", sha256.Sum256([]byte(cookie.Value)))
		case "hg_session":
			jar.siteAge = cookie.MaxAge
			jar.siteID = fmt.Sprintf("%x", sha256.Sum256([]byte(cookie.Value)))
		}
	}
}

func TestSessionLifetimes(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("changes global login settings on the disposable CI database")
	}
	control, port := startServer(t, exe, false)
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	trackedBrowser := func() (*http.Client, *sessionJar) {
		client := browser(t)
		jar := &sessionJar{CookieJar: client.Jar}
		client.Jar = jar
		return client, jar
	}
	admin, original := trackedBrowser()
	password := os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")
	credentials := map[string]string{"username": "admin", "password": password}
	request(t, admin, "POST", control+"/api/login", credentials, 200)
	settings := control + "/system/sessions"
	page := request(t, admin, "GET", settings, nil, 200)
	save := func(controlMinutes, siteMinutes, want int) {
		t.Helper()
		request(t, admin, "POST", settings, url.Values{
			"csrf_token":    {formValue(t, page, "csrf_token")},
			"control_value": {strconv.Itoa(controlMinutes)}, "control_unit": {"minutes"},
			"site_value": {strconv.Itoa(siteMinutes)}, "site_unit": {"minutes"},
		}, want)
	}
	if original.controlAge != 43200 || formValue(t, page, "control_value") != "12" || formValue(t, page, "site_value") != "12" {
		t.Fatal("session defaults must preserve 12-hour logins")
	}
	t.Cleanup(func() { save(720, 720, 200) })
	save(120, 7, 200)
	save(0, 2, 400)
	save(1, 525601, 400)
	checkControl := func(jar *sessionJar, want int) {
		t.Helper()
		var seconds int
		err := db.QueryRow("SELECT EXTRACT(epoch FROM expires_at-authenticated_at)::int FROM control_sessions WHERE id=$1", jar.controlID).Scan(&seconds)
		if err != nil || seconds != want || jar.controlAge != want {
			t.Fatalf("control lifetime db=%d cookie=%d want=%d err=%v", seconds, jar.controlAge, want, err)
		}
	}
	checkControl(original, 43200)
	newer, api := trackedBrowser()
	request(t, newer, "POST", control+"/api/login", credentials, 200)
	checkControl(api, 7200)
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	origin := fmt.Sprintf("http://session-%s.test:%d", tag, port)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	t.Cleanup(up.Close)
	var app site
	created := request(t, admin, "POST", control+"/api/sites", map[string]any{
		"name": tag, "public_url": origin, "upstream_url": up.URL, "policy": "authenticated",
		"enabled": true, "user_auth": true, "password_auth": true,
	}, 201)
	if err := json.Unmarshal(created.body, &app); err != nil || app.ID == 0 {
		t.Fatal("missing private site")
	}
	path := fmt.Sprintf("/sites/%d", app.ID)
	t.Cleanup(func() { request(t, admin, "DELETE", control+"/api"+path, nil, 204) })
	editor := request(t, admin, "GET", control+path+"/edit", nil, 200)
	secret := "duration-" + tag
	submitForm(t, admin, editor, control+path+"/passwords", url.Values{"name": {"test"}, "password": {secret}})
	guest, independent := trackedBrowser()
	waitNodeStatus(t, guest, origin, 200)
	gate := request(t, guest, "GET", origin, nil, 200)
	request(t, guest, "POST", origin+"/_gateway/login", url.Values{
		"csrf_token": {formValue(t, gate, "csrf_token")}, "password": {secret}, "return": {gate.url.Query().Get("return")},
	}, 200)
	checkSite := func(jar *sessionJar, seconds int) {
		t.Helper()
		var remaining int
		err := db.QueryRow("SELECT EXTRACT(epoch FROM expires_at-now())::int FROM site_sessions WHERE id=$1", jar.siteID).Scan(&remaining)
		if err != nil || remaining > seconds || remaining < seconds-15 || jar.siteAge != seconds {
			t.Fatalf("site lifetime db=%d cookie=%d want=%d err=%v", remaining, jar.siteAge, seconds, err)
		}
	}
	checkSite(independent, 420)
	signIn := func() *sessionJar {
		t.Helper()
		member, jar := trackedBrowser()
		submitLogin(t, member, request(t, member, "GET", origin, nil, 200), control, "admin", password)
		return jar
	}
	member := signIn()
	checkControl(member, 7200)
	checkSite(member, 420)
	save(3, 15, 200)
	capped := signIn()
	checkControl(capped, 180)
	var sameExpiry bool
	err = db.QueryRow(`SELECT s.expires_at=c.expires_at FROM site_sessions s JOIN control_sessions c ON c.id=s.control_id
        WHERE s.id=$1 AND c.id=$2`, capped.siteID, capped.controlID).Scan(&sameExpiry)
	if err != nil || !sameExpiry || capped.siteAge > 180 || capped.siteAge <= 0 {
		t.Fatal("site login escaped control session expiry")
	}
}
