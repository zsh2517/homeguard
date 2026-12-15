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
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"homelab-gateway/internal/audit"
)

func formValue(t *testing.T, page response, name string) string {
	t.Helper()
	match := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]+)"`).FindSubmatch(page.body)
	if match == nil {
		t.Fatalf("expected hidden input %s on %s", name, page.url.Path)
	}
	return string(match[1])
}

func sitePasswordAction(t *testing.T, sitePath string, editor response) string {
	t.Helper()
	action := regexp.MustCompile(regexp.QuoteMeta(sitePath) + `/passwords/[0-9]+`).FindString(string(editor.body))
	if action == "" {
		t.Fatal("missing site-password edit action")
	}
	return action
}

func copyCredential(t *testing.T, client *http.Client, endpoint, csrf, auditID string, want int, secret string) {
	t.Helper()
	readCredential(t, client, endpoint, csrf, auditID, "copy", want, secret)
}

func readCredential(t *testing.T, client *http.Client, endpoint, csrf, auditID, action string, want int, secret string) {
	t.Helper()
	fields := url.Values{"credential_action": {action}, "csrf_token": {csrf}}
	if auditID != "" {
		fields.Set("audit_id", auditID)
	}
	r, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(fields.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Accept", "text/plain")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != want {
		t.Fatalf("copy credential status %d, expected %d", resp.StatusCode, want)
	}
	if want == http.StatusOK {
		if string(body) != secret || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
			t.Fatal("selected credential response or cache headers incorrect")
		}
	} else if strings.Contains(string(body), secret) {
		t.Fatal("denied copy request disclosed a credential")
	}
}

func verifyAuditPageBoundary(t *testing.T, db *sql.DB, admin, visitor *http.Client, control, domain, upstreamPage, password string) {
	t.Helper()
	listURL := control + "/audit?" + url.Values{"site": {domain}}.Encode()
	first := request(t, admin, "GET", listURL, nil, 200)
	id := formValue(t, first, "audit_id")
	eventID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal("invalid audit id")
	}
	var newer int
	if err := db.QueryRow("SELECT count(*) FROM audit_events WHERE site_domain=$1 AND id>$2", domain, eventID).Scan(&newer); err != nil {
		t.Fatal(err)
	}
	if newer >= audit.PageSize {
		t.Fatal("credential already outside the test's first page")
	}
	for i := newer; i < audit.PageSize-1; i++ {
		request(t, visitor, "GET", upstreamPage, nil, 200)
	}
	page := request(t, admin, "GET", listURL, nil, 200)
	if formValue(t, page, "audit_id") != id {
		t.Fatal("missing credential at the audit page boundary")
	}
	m := regexp.MustCompile(`action="([^"]+)" data-password-actions`).FindSubmatch(page.body)
	if m == nil {
		t.Fatal("missing audit action")
	}
	postURL, err := url.Parse(html.UnescapeString(string(m[1])))
	if err != nil || postURL.Path != "/audit" || postURL.Query().Get("through") == "" {
		t.Fatal("audit form lacks a fixed upper bound")
	}
	// A real site access pushes the credential to position 51 in a fresh view.
	request(t, visitor, "GET", upstreamPage, nil, 200)
	fresh := request(t, admin, "GET", listURL, nil, 200)
	needle := `name="audit_id" value="` + id + `"`
	if strings.Contains(string(fresh.body), needle) {
		t.Fatal("new query did not refresh the audit window")
	}
	copyCredential(t, admin, control+postURL.RequestURI(), formValue(t, page, "csrf_token"), id, 200, password)
	next := regexp.MustCompile(`href="([^"]+)">下一页`).FindSubmatch(page.body)
	if next == nil {
		t.Fatal("missing second page")
	}
	nextURL, err := url.Parse(html.UnescapeString(string(next[1])))
	if err != nil || nextURL.Query().Get("through") != postURL.Query().Get("through") {
		t.Fatal("pagination changed the audit window")
	}
	second := request(t, admin, "GET", control+nextURL.RequestURI(), nil, 200)
	if strings.Contains(string(second.body), needle) {
		t.Fatal("credential duplicated across pages")
	}
}

func TestSitePasswordAudit(t *testing.T) {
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
	admin, visitor := browser(t), browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)

	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	domain := "password-" + tag + ".test"
	origin := fmt.Sprintf("http://%s:%d", domain, port)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.URL.RequestURI()) }))
	defer upstream.Close()
	created := request(t, admin, "POST", control+"/api/sites", map[string]any{"name": "Audit fixture " + tag, "public_url": origin,
		"upstream_url": upstream.URL, "enabled": true, "policy": "allowlist", "user_auth": false, "password_auth": true, "access_log_mode": "brief"}, 201)
	var row site
	if json.Unmarshal(created.body, &row) != nil || row.ID == 0 {
		t.Fatal("missing new site ID")
	}
	sitePath := fmt.Sprintf("/sites/%d", row.ID)
	t.Cleanup(func() { request(t, admin, "DELETE", control+"/api"+sitePath, nil, 204) })
	editor := request(t, admin, "GET", control+sitePath+"/edit", nil, 200)
	password := "visit-" + tag
	expired := "old-" + tag
	wrong := "typo-" + tag
	passwordForm := control + sitePath + "/passwords"
	editor = submitForm(t, admin, editor, passwordForm, url.Values{"name": {"Active fixture"}, "password": {password}})
	action := sitePasswordAction(t, sitePath, editor)
	editor = submitForm(t, admin, editor, passwordForm, url.Values{"name": {"Expired fixture"}, "password": {expired}, "expires_at": {"2000-01-01T00:00"}})
	if strings.Contains(string(editor.body), password) || strings.Contains(string(editor.body), expired) {
		t.Fatal("initial password table contains plaintext")
	}
	revealURL := control + action + "/reveal"
	csrf := formValue(t, editor, "csrf_token")
	copyCredential(t, admin, revealURL, csrf, "", 200, password)
	copyCredential(t, admin, revealURL, "", "", 403, password)
	fallback := submitForm(t, admin, editor, revealURL, url.Values{})
	if !strings.Contains(string(fallback.body), password) || !strings.Contains(string(fallback.body), "data-password-actions") || strings.Contains(string(fallback.body), expired) {
		t.Fatal("site password fallback did not show only the selected credential")
	}
	dest := "/photos?id=7"
	attempt := func(input string, want int) response {
		t.Helper()
		page := request(t, visitor, "GET", origin+dest, nil, 200)
		if page.url.Path != "/_gateway/login" || strings.Contains(string(page.body), "使用账户登录") {
			t.Fatal("password-only site initiated account login")
		}
		return request(t, visitor, "POST", origin+"/_gateway/login", url.Values{"csrf_token": {formValue(t, page, "csrf_token")}, "return": {dest}, "password": {input}}, want)
	}
	if res := attempt(wrong, 401); !strings.Contains(string(res.body), "密码错误") {
		t.Fatal("missing invalid-password message")
	}
	if res := attempt(expired, 403); !strings.Contains(string(res.body), "已过期") {
		t.Fatal("missing expiry message")
	}
	if res := attempt(password, 200); res.url.String() != origin+dest || string(res.body) != dest {
		t.Fatal("password login did not restore upstream path")
	}
	verifyAuditPageBoundary(t, db, admin, visitor, control, domain, origin+dest, password)
	submitForm(t, admin, editor, control+action, url.Values{"name": {"Active fixture"}})
	if res := request(t, visitor, "GET", origin+dest, nil, 403); !strings.Contains(string(res.body), "已停用") {
		t.Fatal("revocation did not terminate existing session")
	}
	if res := attempt(password, 403); !strings.Contains(string(res.body), "已停用") {
		t.Fatal("disabled password accepted")
	}

	filter := control + "/audit?" + url.Values{"site": {domain}, "kind": {"site_password"}}.Encode()
	okURL, badURL := filter+"&result=success", filter+"&result=failure"
	okPage := request(t, admin, "GET", okURL, nil, 200)
	if !strings.Contains(string(okPage.body), "********") || strings.Contains(string(okPage.body), password) {
		t.Fatal("successful audit row should mask the secret by default")
	}
	auditID := formValue(t, okPage, "audit_id")
	copyCredential(t, admin, okURL, formValue(t, okPage, "csrf_token"), auditID, 200, password)
	copyCredential(t, admin, okURL, "", auditID, 403, password)
	revealed := submitForm(t, admin, okPage, okURL, url.Values{"audit_id": {auditID}})
	if !strings.Contains(string(revealed.body), password) {
		t.Fatal("successful row did not reveal its configured credential")
	}
	failure := request(t, admin, "GET", badURL, nil, 200)
	for _, marker := range []string{"invalid_password", "password_expired", "password_disabled"} {
		if !strings.Contains(string(failure.body), marker) {
			t.Errorf("missing failure reason %s", marker)
		}
	}
	if strings.Contains(string(failure.body), `name="audit_id"`) || strings.Contains(string(failure.body), password) || strings.Contains(string(failure.body), wrong) {
		t.Fatal("failed attempts exposed a secret or reveal control")
	}
	// Failed rows deliberately have no reveal form or ID in the HTML. Obtain the
	// ID of our own fixture to verify the POST handler also enforces the rule.
	var failed int64
	if err = db.QueryRow(`SELECT id FROM audit_events WHERE site_id=$1 AND reason='invalid_password' AND kind='site_password' ORDER BY id DESC LIMIT 1`, row.ID).Scan(&failed); err != nil {
		t.Fatal(err)
	}
	copyCredential(t, admin, badURL, formValue(t, failure, "csrf_token"), strconv.FormatInt(failed, 10), 404, password)
	copyCredential(t, admin, badURL, formValue(t, failure, "csrf_token"), auditID, 404, password)
	denied := submitForm(t, admin, failure, badURL, url.Values{"audit_id": {strconv.FormatInt(failed, 10)}})
	if !strings.Contains(string(denied.body), "无可查看") || strings.Contains(string(denied.body), password) || strings.Contains(string(denied.body), wrong) {
		t.Fatal("failed audit row returned sensitive data")
	}

	ordinary := browser(t)
	u := account{Username: "audit-" + tag, Password: "user-" + tag, Role: "user", Enabled: true}
	save := request(t, admin, "POST", control+"/api/users", u, 201)
	var user account
	if json.Unmarshal(save.body, &user) != nil || user.ID < 1 {
		t.Fatal("invalid user fixture")
	}
	t.Cleanup(func() {
		request(t, admin, "DELETE", fmt.Sprintf("%s/api/users/%d", control, user.ID), nil, 204)
	})
	request(t, ordinary, "POST", control+"/api/login", map[string]string{"username": u.Username, "password": u.Password}, 200)
	request(t, ordinary, "GET", okURL, nil, 403)
	profile := request(t, ordinary, "GET", control+"/profile", nil, 200)
	copyCredential(t, ordinary, revealURL, formValue(t, profile, "csrf_token"), "", 403, password)
	copyCredential(t, ordinary, okURL, formValue(t, profile, "csrf_token"), auditID, 403, password)
	request(t, ordinary, "POST", okURL, url.Values{"audit_id": {auditID}, "csrf_token": {formValue(t, profile, "csrf_token")}}, 403)
}
