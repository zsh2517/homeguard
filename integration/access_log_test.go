package integration

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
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
)

type accessRow struct{ method, result, reason, verb, path, query, domain string }

func accessRows(t *testing.T, db *sql.DB, id int64) []accessRow {
	t.Helper()
	rows, err := db.Query(`SELECT method,result,reason,request_method,request_path,request_query,site_domain
        FROM audit_events WHERE kind='site_access' AND site_id=$1 ORDER BY id`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var result []accessRow
	for rows.Next() {
		var row accessRow
		if err := rows.Scan(&row.method, &row.result, &row.reason, &row.verb, &row.path, &row.query, &row.domain); err != nil {
			t.Fatal(err)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSiteAccessLogModes(t *testing.T) {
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
	admin := browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			_, _ = io.Copy(w, r.Body)
		} else {
			fmt.Fprint(w, r.URL.RequestURI())
		}
	}))
	defer upstream.Close()

	for _, mode := range []string{"off", "brief", "detailed"} {
		t.Run(mode, func(t *testing.T) {
			tag := strconv.FormatInt(time.Now().UnixNano(), 36)
			domain := "logs-" + tag + ".test"
			alias := "alias-" + domain
			entry := fmt.Sprintf("http://%s:%d", alias, port)
			siteInput := map[string]any{"name": mode, "policy": "public", "enabled": true, "upstream_url": upstream.URL,
				"public_url": fmt.Sprintf("http://%s:%d", domain, port), "aliases": []string{entry}, "user_auth": false, "password_auth": true}
			// Verify off is also the creation default for API consumers that omit the field.
			if mode != "off" {
				siteInput["access_log_mode"] = mode
			}
			created := request(t, admin, "POST", control+"/api/sites", siteInput, 201)
			var s site
			if json.Unmarshal(created.body, &s) != nil || s.ID < 1 {
				t.Fatal("site creation failed")
			}
			sitePath := fmt.Sprintf("/sites/%d", s.ID)
			t.Cleanup(func() { request(t, admin, "DELETE", control+"/api"+sitePath, nil, 204) })
			v := browser(t)
			path := "/report/a%2Fb"
			query := "tag=x%2Fy&tag=x+y&sort=b"
			target := entry + path + "?" + query
			body := "body-only-" + tag
			sendPost := func(want int) {
				t.Helper()
				res := request(t, v, "POST", target, map[string]string{"marker": body}, want)
				if want == 200 && !strings.Contains(string(res.body), body) {
					t.Fatal("request body was not forwarded intact")
				}
			}
			sendPost(200)
			handshake := "handshake-only-" + tag
			request(t, v, "GET", entry+"/_gateway/oidc/callback?code="+handshake, nil, 400)
			request(t, v, "GET", entry+"/_gateway/upstream-resource?view=calendar", nil, 200)

			siteInput["policy"] = "allowlist"
			request(t, admin, "PUT", control+"/api"+sitePath, siteInput, 200)
			password := "fixture-" + tag
			edit := request(t, admin, "GET", control+sitePath+"/edit", nil, 200)
			edit = submitForm(t, admin, edit, control+sitePath+"/passwords", url.Values{"name": {"visitor"}, "password": {password}})

			sendPost(401)
			form := request(t, v, "GET", target, nil, 200)
			login := url.Values{"csrf_token": {formValue(t, form, "csrf_token")}, "return": {path + "?" + query}, "password": {"wrong-fixture"}}
			request(t, v, "POST", entry+"/_gateway/login", login, 401)
			login.Set("password", password)
			request(t, v, "POST", entry+"/_gateway/login", login, 200)
			sendPost(200)
			action := sitePasswordAction(t, sitePath, edit)
			submitForm(t, admin, edit, control+action, url.Values{"name": {"visitor"}})
			request(t, v, "GET", target, nil, 403)

			var authLogins, leaks int
			err := db.QueryRow(`SELECT count(*) FILTER (WHERE kind='site_password'),
                count(*) FILTER (WHERE strpos(row_to_json(a)::text,$2)>0 OR strpos(row_to_json(a)::text,$3)>0 OR strpos(row_to_json(a)::text,$4)>0)
                FROM audit_events a WHERE site_id=$1`, s.ID, body, handshake, password).Scan(&authLogins, &leaks)
			if err != nil {
				t.Fatal(err)
			}
			if authLogins != 2 || leaks != 0 {
				t.Fatalf("identity event count %d, leaked markers %d", authLogins, leaks)
			}
			rows := accessRows(t, db, s.ID)
			if mode == "off" {
				if len(rows) != 0 {
					t.Fatalf("disabled logging recorded %d accesses", len(rows))
				}
				return
			}
			expected := []accessRow{
				{method: "public", result: "success", verb: "POST"},
				{method: "public", result: "success", verb: "GET", path: "/_gateway/upstream-resource", query: "view=calendar"},
				{result: "failure", reason: "authentication_required", verb: "POST"},
				{result: "failure", reason: "authentication_required", verb: "GET"},
				{method: "password", result: "success", verb: "GET"},
				{method: "password", result: "success", verb: "POST"},
				{method: "password", result: "failure", reason: "password_disabled", verb: "GET"},
			}
			if len(rows) != len(expected) {
				t.Fatalf("expected %d access events, got %d", len(expected), len(rows))
			}
			for i, want := range expected {
				want.domain = alias
				if want.path == "" {
					want.path = path
					want.query = query
				}
				if mode != "detailed" {
					want.verb = ""
					want.path = ""
					want.query = ""
				}
				if rows[i] != want {
					t.Errorf("row %d: got %+v, want %+v", i, rows[i], want)
				}
			}
			if mode == "detailed" {
				checkAuditRequestFilters(t, admin, control, alias, path, query)
			}
		})
	}
}

func checkAuditRequestFilters(t *testing.T, admin *http.Client, control, domain, path, query string) {
	t.Helper()
	filters := url.Values{
		"kind": {"site_access"}, "site": {domain}, "method": {"public"},
		"request_method": {"POST"}, "path": {"a%2Fb"}, "query": {query},
	}
	page := func() string {
		t.Helper()
		return string(request(t, admin, http.MethodGet, control+"/audit?"+filters.Encode(), nil, http.StatusOK).body)
	}
	// Check the result cell itself: the search form also echoes its filter values.
	cell := "<code>" + html.EscapeString("POST "+path+"?"+query) + "</code>"
	if strings.Count(page(), cell) != 1 {
		t.Fatal("expected one matching, HTML-escaped HTTP request in the audit table")
	}
	for field, missing := range map[string]string{"request_method": "HEAD", "path": "/not-recorded", "query": "tag=absent"} {
		actual := filters.Get(field)
		filters.Set(field, missing)
		if body := page(); strings.Contains(body, "<tbody>") || !strings.Contains(body, "没有匹配的审计记录") {
			t.Errorf("non-matching %s filter returned an audit entry", field)
		}
		filters.Set(field, actual)
	}
}
