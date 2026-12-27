package integration

import (
	"database/sql"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLogFilters(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run PostgreSQL integration tests")
	}
	control, _ := startServer(t, exe, false)
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	admin, member := browser(t), browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	number := func(n int64) string { return strconv.FormatInt(n, 10) }
	create := func(resource string, body any) int64 {
		t.Helper()
		endpoint := control + "/api/" + resource
		var created struct{ ID int64 }
		if err := json.Unmarshal(request(t, admin, "POST", endpoint, body, 201).body, &created); err != nil || created.ID < 1 {
			t.Fatalf("create %s: %v", resource, err)
		}
		t.Cleanup(func() { request(t, admin, "DELETE", endpoint+"/"+number(created.ID), nil, 204) })
		return created.ID
	}
	tag := "filter-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	alice, bob, former := tag+"-a", tag+"-b", tag+",former"
	aliceID := create("users", map[string]string{"username": alice, "password": tag})
	bobID := create("users", map[string]string{"username": bob, "password": tag})
	request(t, member, "POST", control+"/api/login", map[string]string{"username": alice, "password": tag}, 200)
	groupA := number(create("user-groups", map[string]any{"name": alice, "user_ids": []int64{aliceID}}))
	groupAB := number(create("user-groups", map[string]any{"name": tag, "user_ids": []int64{aliceID, bobID}}))
	noUsers := number(create("user-groups", map[string]string{"name": tag + "-empty"}))
	domainA, domainB, alias := alice+".test", bob+".test", tag+".test"
	newSite := func(host string, aliases ...string) int64 {
		return create("sites", map[string]any{"name": host, "public_url": "http://" + host,
			"aliases": aliases, "policy": "public", "upstream_url": "http://127.0.0.1:8080"})
	}
	siteA, siteB := newSite(domainA, "http://"+alias), newSite(domainB)
	newGroup := func(name string, ids ...int64) string {
		return number(create("site-groups", map[string]any{"name": name, "policy": "public", "site_ids": ids}))
	}
	sitesA, sitesB, noSites := newGroup(domainA, siteA), newGroup(domainB, siteB), newGroup(alias)

	// Use the same records in both tables. Some recorded names no longer
	// identify the actor. Only audits can prefer the stable actor ID.
	base := "/" + tag + "/"
	for _, row := range []struct {
		siteID, node, actor int64
		host, user, path    string
	}{
		{siteA, 1, 0, domainA, alice, base + "%_a.json"},
		{siteA, 2, 0, alias, bob, base + "xyzXa.json"},
		{siteB, 3, bobID, domainB, alice, base + "asset.css"},
		{siteB, 1, 0, domainB, alice, "/other" + base + "%_a.json"},
		{siteB, 2, aliceID, domainB, former, base + "static.js"},
		{siteB, 3, 0, domainB, former, base + "static.css"},
	} {
		_, err := db.Exec(`WITH entry AS (
			INSERT INTO access_logs(occurred_at,site_id,node_id,site_domain,host,username,request_path,
				request_method,request_query,protocol,status_code,request_bytes,response_bytes,duration_us,
				auth_method,auth_result,reason,password_name,user_agent,referer)
			VALUES(now(),$1,$2,$3,$3,$4,$5,'GET','','HTTP/1.1',200,0,0,1,'account','success','','','','')
			RETURNING site_id,site_domain,username,request_path
		) INSERT INTO audit_events(kind,result,method,reason,actor_id,site_id,site_domain,username,request_method,request_path)
			SELECT 'site_access','success','account','',NULLIF($6::bigint,0),site_id,site_domain,username,'GET',request_path FROM entry`,
			row.siteID, row.node, row.host, row.user, row.path, row.actor)
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(path string, q url.Values, want int) {
		t.Helper()
		if !q.Has("path") {
			q.Set("path", base)
		}
		res := request(t, admin, "GET", control+path+"/count?"+q.Encode(), nil, 200)
		if got := strings.TrimSpace(string(res.body)); got != strconv.Itoa(want) {
			t.Errorf("%s %v: count %q, want %d", path, q, got, want)
		}
	}
	both := func(q url.Values, access, audit int) {
		t.Helper()
		check("/access-logs", q, access)
		check("/audit", q, audit)
	}
	both(url.Values{}, 6, 6)
	both(url.Values{"site_id": {number(siteA), number(siteB)}}, 6, 6)
	both(url.Values{"site": {strings.ToUpper(domainA), alias}}, 2, 2)
	both(url.Values{"username": {alice, bob, alice}}, 4, 4)
	both(url.Values{"username": {former}}, 2, 2)
	both(url.Values{"site_id": {number(siteA)}, "site": {domainB}}, 0, 0)
	both(url.Values{"site": {alias, domainB}, "username": {alice, bob}}, 3, 3)
	both(url.Values{"site_group_id": {sitesA, sitesB}}, 6, 6)
	both(url.Values{"site_group_id": {sitesA}, "user_group_id": {groupA}}, 1, 1)
	both(url.Values{"site_group_id": {noSites}}, 0, 0)
	both(url.Values{"user_group_id": {noUsers}}, 0, 0)
	both(url.Values{"user_group_id": {groupA, groupAB}}, 4, 5)
	both(url.Values{"user_group_id": {groupA}, "username": {alice}}, 3, 2)
	both(url.Values{"user_group_id": {groupA}, "username": {former}}, 0, 1)
	check("/access-logs", url.Values{"node_id": {"1", "2"}}, 4)

	both(url.Values{"path_mode": {"contains"}, "path": {base + "%_"}}, 2, 2)
	both(url.Values{"path_mode": {"prefix"}, "path": {base + "%_"}}, 1, 1)
	both(url.Values{"path_mode": {"suffix"}, "path": {base + "%_a.json"}}, 2, 2)
	both(url.Values{"path_mode": {"exact"}, "path": {base + "%_a.json"}}, 1, 1)
	both(url.Values{"path_mode": {"regex"}, "path": {"^" + base + `(?=static).+\.(js|css)$`}}, 2, 2)
	for _, path := range []string{"/access-logs", "/audit"} {
		request(t, member, "GET", control+path+"/count", nil, 403)
		// PostgreSQL must reject invalid expressions even if no rows match.
		bad := url.Values{"path_mode": {"regex"}, "path": {"["}, "user_group_id": {noUsers}}
		request(t, admin, "GET", control+path+"?"+bad.Encode(), nil, 400)
		request(t, admin, "GET", control+path+"/count?"+bad.Encode(), nil, 400)
	}
	// Re-evaluate current membership for the same historical requests.
	request(t, admin, "PUT", control+"/api/user-groups/"+groupA, map[string]any{"name": alice, "user_ids": []int64{bobID}}, 200)
	both(url.Values{"user_group_id": {groupA}}, 1, 2)
	request(t, admin, "PUT", control+"/api/site-groups/"+sitesA, map[string]any{"name": domainA, "policy": "public", "site_ids": []int64{}}, 200)
	both(url.Values{"site_group_id": {sitesA}}, 0, 0)

	verifyLogPaging(t, db, admin, control, base, alice, bob, siteA, siteB)
}

func verifyLogPaging(t *testing.T, db *sql.DB, admin *http.Client, control, base, alice, bob string, siteA, siteB int64) {
	t.Helper()
	prefix := base + "page/"
	appendRows := func(start, end int) {
		t.Helper()
		_, err := db.Exec(`WITH batch AS (
			INSERT INTO access_logs(occurred_at,site_id,node_id,site_domain,host,username,request_path,
				request_method,request_query,protocol,status_code,request_bytes,response_bytes,duration_us,
				auth_method,auth_result,reason,password_name,user_agent,referer)
			SELECT now(),CASE WHEN n%2=0 THEN $1::bigint ELSE $2::bigint END,1,'demo.test','demo.test',
				CASE WHEN n%2=0 THEN $3::text ELSE $4::text END,$5::text||n::text,
				'GET','','HTTP/1.1',200,0,0,1,'account','success','','','',''
			FROM generate_series($6::int,$7::int) n ORDER BY n
			RETURNING id,site_id,site_domain,username,request_path
		) INSERT INTO audit_events(kind,result,method,reason,site_id,site_domain,username,request_method,request_path)
			SELECT 'site_access','success','account','',site_id,site_domain,username,'GET',request_path FROM batch ORDER BY id`,
			siteA, siteB, alice, bob, prefix, start, end)
		if err != nil {
			t.Fatal(err)
		}
	}
	appendRows(1, 43)
	query := url.Values{"site_id": {strconv.FormatInt(siteA, 10), strconv.FormatInt(siteB, 10)}, "username": {alice, bob},
		"path_mode": {"prefix"}, "path": {prefix}, "page_size": {"20"}}
	read := func(link string) string {
		t.Helper()
		return string(request(t, admin, "GET", control+link, nil, 200).body)
	}
	findLink := func(body, pattern string) string {
		t.Helper()
		match := regexp.MustCompile(pattern).FindStringSubmatch(body)
		if match == nil {
			t.Fatalf("missing pagination control %s", pattern)
		}
		return html.UnescapeString(match[1])
	}
	const next = `href="([^"]+)">下一页`
	const prev = `href="([^"]+)">上一页`
	const count = `data-count-url="([^"]+)"`
	for idx, path := range []string{"/audit", "/access-logs"} {
		n := 43 + idx
		first := read(path + "?" + query.Encode())
		appendRows(n+1, n+1)
		if got := read(findLink(first, count)); got != strconv.Itoa(n) {
			t.Fatalf("%s: window count %s, want %d", path, got, n)
		}
		secondURL := findLink(first, next)
		link, err := url.Parse(secondURL)
		if err != nil || link.Query().Get("before") == "" || link.Query().Get("through") == "" || link.Query().Get("page_size") != "20" ||
			len(link.Query()["username"]) != 2 || len(link.Query()["site_id"]) != 2 || link.Query().Get("path_mode") != "prefix" {
			t.Fatalf("lost filters or row boundary: %s", secondURL)
		}
		second := read(secondURL)
		third := read(findLink(second, next))
		reverseURL := findLink(third, prev)
		if !strings.Contains(reverseURL, "after=") || strings.Contains(third, ">下一页</a>") || read(findLink(third, count)) != strconv.Itoa(n) {
			t.Fatalf("%s: inconsistent last page", path)
		}
		back := read(reverseURL)
		rows := regexp.MustCompile(regexp.QuoteMeta(prefix) + `([0-9]+)</code>`)
		if path == "/access-logs" {
			rows = regexp.MustCompile(regexp.QuoteMeta(prefix) + `([0-9]+) HTTP/1.1</code>`)
		}
		for _, page := range []struct {
			body string
			top  int
		}{{first, n}, {second, n - 20}, {third, n - 40}, {back, n - 20}} {
			top := page.top
			matches := rows.FindAllStringSubmatch(page.body, -1)
			if len(matches) != min(top, 20) {
				t.Fatalf("%s: got %d rows for page starting at %d", path, len(matches), top)
			}
			for j, m := range matches {
				if m[1] != strconv.Itoa(top-j) {
					t.Fatalf("%s: expected row %d, got %s", path, top-j, m[1])
				}
			}
		}
	}
}
