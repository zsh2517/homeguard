package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/accesslog"
)

func TestRequestLogModesAndLoginTrace(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	binary, err := filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	control, port := startServer(t, binary, true)
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.Method == "POST" {
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = io.WriteString(w, "hello")
	}))
	defer upstream.Close()
	admin, member, guest := browser(t), browser(t), browser(t)
	pass := os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": pass}, 200)
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	host := fmt.Sprintf("trace-%s.test:%d", tag, port)
	origin := "http://" + host
	in := map[string]any{"name": tag, "public_url": origin, "upstream_url": upstream.URL, "enabled": true,
		"policy": "authenticated", "user_auth": true, "password_auth": true}
	var app site
	created := request(t, admin, "POST", control+"/api/sites", in, 201)
	if json.Unmarshal(created.body, &app) != nil || app.ID <= 0 {
		t.Fatal("missing test site")
	}
	editPath := fmt.Sprintf("/sites/%d", app.ID)
	api := control + "/api" + editPath
	t.Cleanup(func() { request(t, admin, "DELETE", api, nil, 204) })
	password := "fixture-" + tag
	editor := request(t, admin, "GET", control+editPath+"/edit", nil, 200)
	submitForm(t, admin, editor, control+editPath+"/passwords", url.Values{"name": {"visitor"}, "password": {password}})

	// Wait for the gateway's asynchronous delivery before changing log modes.
	waitRow := func(path, method string) accesslog.Row {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for {
			rows, _, err := accesslog.List(context.Background(), db, accesslog.Filter{SiteID: app.ID, Page: 1, Path: path, AuthMethod: method})
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) > 0 {
				return rows[0]
			}
			if time.Now().After(deadline) {
				t.Fatalf("missing access log %s (%s)", path, method)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	checkTrace := func(row accesslog.Row, kind string, cli *http.Client) string {
		t.Helper()
		var count int
		if err := db.QueryRow(`SELECT count(*) FROM audit_events WHERE site_id=$1 AND session_ref=$2 AND kind=$3 AND result='success'`, app.ID, row.SessionRef, kind).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if len(row.SessionRef) != 32 || count != 1 {
			t.Fatalf("missing unique session link to %s", kind)
		}
		raw := ""
		u, _ := url.Parse(origin)
		for _, c := range cli.Jar.Cookies(u) {
			if c.Name == "hg_session" {
				raw = c.Value
			}
		}
		if raw == "" || accesslog.SessionRef(raw) != row.SessionRef {
			t.Fatal("trace does not refer to the issued site cookie")
		}
		logs := string(request(t, admin, "GET", control+"/access-logs?session="+row.SessionRef+"&ip=127.0.0.0%2F8&status=2xx", nil, 200).body)
		audit := string(request(t, admin, "GET", control+"/audit?session="+row.SessionRef, nil, 200).body)
		if !strings.Contains(logs, "/audit?session="+row.SessionRef) || !strings.Contains(audit, "/access-logs?session="+row.SessionRef) {
			t.Fatal("session links or filters missing")
		}
		return raw
	}

	secret := "query-only-" + tag
	path := "/archive/a%2Fb?item=1&token=" + secret + "&item=2"
	page := request(t, guest, "GET", origin+path, nil, 200)
	login := url.Values{"csrf_token": {formValue(t, page, "csrf_token")}, "return": {path}, "password": {password}}
	request(t, guest, "POST", origin+"/_gateway/login", login, 200)
	basic := waitRow("/archive/", "password")
	if basic.Details != nil || basic.Status != 200 || basic.IP != "127.0.0.1" || basic.Host != host || basic.Path != "/archive/a%2Fb" ||
		basic.Query != "item=1&token=[redacted]&item=2" || basic.ResponseBytes != 5 || basic.PasswordID == 0 || basic.PasswordName != "visitor" ||
		basic.AuthResult != "success" || basic.NodeID == 0 {
		t.Fatal("wrong default basic record")
	}
	passwordCookie := checkTrace(basic, "site_password", guest)
	submitLogin(t, member, request(t, member, "GET", origin+"/account", nil, 200), control, "admin", pass)
	accountRow := waitRow("/account", "account")
	if accountRow.SessionRef == basic.SessionRef || accountRow.Username != "admin" {
		t.Fatal("distinct logins must have distinct references")
	}
	accountCookie := checkTrace(accountRow, "oidc_login", member)

	in["request_log_mode"] = "off"
	request(t, admin, "PUT", api, in, 200)
	request(t, guest, "GET", origin+"/off", nil, 200)
	in["request_log_mode"] = "detailed"
	request(t, admin, "PUT", api, in, 200)
	delete(in, "request_log_mode")
	request(t, admin, "PUT", api, in, 200) // legacy API updates preserve the configured level
	marker := "body-only-" + tag
	payload := map[string]string{"post": marker}
	request(t, guest, "POST", origin+"/details", payload, 201)
	detail := waitRow("/details", "password")
	data, _ := json.Marshal(payload)
	if detail.SessionRef != basic.SessionRef || detail.RequestBytes != int64(len(data)) || detail.Status != 201 ||
		detail.Details == nil || detail.Details.UpstreamStatus != 201 || detail.Details.RequestType != "application/json" ||
		detail.Details.ResponseType != "text/plain" || "http://"+detail.Details.Upstream != upstream.URL {
		t.Fatal("wrong detailed event or lost cached session link")
	}
	var leaks, denials int
	err = db.QueryRow(`SELECT count(*) FILTER (WHERE request_path IN ('/off','/_gateway/login','/_gateway/login/account','/_gateway/oidc/callback')
        OR strpos(row_to_json(a)::text,$2)>0 OR strpos(row_to_json(a)::text,$3)>0 OR strpos(row_to_json(a)::text,$4)>0
        OR strpos(row_to_json(a)::text,$5)>0 OR strpos(row_to_json(a)::text,$6)>0),
        count(*) FILTER (WHERE auth_result='failure' AND reason='authentication_required' AND session_ref IS NULL)
        FROM access_logs a WHERE site_id=$1`, app.ID, marker, password, passwordCookie, accountCookie, secret).Scan(&leaks, &denials)
	if err != nil {
		t.Fatal(err)
	}
	if leaks != 0 || denials < 2 || len(accessRows(t, db, app.ID)) != 0 {
		t.Fatalf("unexpected records or secrets (%d), denials (%d), or legacy audit setting changed", leaks, denials)
	}
	exact := fmt.Sprintf("/access-logs?status=201&site_id=%d&method=password", app.ID)
	if !strings.Contains(string(request(t, admin, "GET", control+exact, nil, 200).body), "POST "+host+"/details") {
		t.Fatal("exact status/host filter missed upstream response")
	}
	request(t, admin, "GET", control+"/access-logs/cleanup?scope=detailed&generate=1", nil, 200)
}
