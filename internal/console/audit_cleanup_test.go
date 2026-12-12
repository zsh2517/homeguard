package console

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestCleanupScopesShareSnapshotAndPredicate(t *testing.T) {
	for _, tc := range []struct{ scope, want string }{
		{"all", ""}, {"access", "kind = 'site_access'"}, {"access_path", "kind = 'site_access'\n  AND request_path <> ''"},
		{"login", "kind IN ('account_login', 'oidc_login', 'site_password', 'external_authorization')"}, {"external_authorization", "kind = 'external_authorization'"},
		{"account_login", "kind = 'account_login'"}, {"oidc_login", "kind = 'oidc_login'"}, {"site_password", "kind = 'site_password'"},
		{"registration", "kind = 'registration'"},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			f := cleanupValues(url.Values{"retention": {"custom"}, "days": {"1"}, "scope": {tc.scope}, "result": {"failure"}, "site_mode": {"id"}, "site_id": {"0042"}})
			preview, deletion, err := cleanupSQL(f)
			if err != nil {
				t.Fatal(err)
			}
			_, p, ok := strings.Cut(preview, "FROM public.audit_events\nWHERE ")
			_, d, okDelete := strings.Cut(deletion, "FROM public.audit_events\nWHERE ")
			if !ok || !okDelete || p != d || !strings.HasPrefix(preview, "BEGIN ISOLATION LEVEL REPEATABLE READ;") || strings.Contains(preview, "DELETE") || strings.Contains(deletion, "COMMIT") {
				t.Fatalf("inconsistent SQL: %s\n%s", preview, deletion)
			}
			for _, want := range []string{"make_interval(days => 1)", "result = 'failure'", "site_id = 42", tc.want} {
				if !strings.Contains(p, want) {
					t.Errorf("missing %q in %s", want, p)
				}
			}
			if tc.scope == "all" && strings.Contains(p, "kind") {
				t.Errorf("unexpected kind predicate: %s", p)
			}
		})
	}
	f := cleanupValues(url.Values{"site_mode": {"domain"}, "domain": {"NAS.Home.Arpa."}})
	_, stmt, err := cleanupSQL(f)
	if err != nil || !strings.Contains(stmt, "site_domain = 'nas.home.arpa'") {
		t.Fatalf("%s, %v", stmt, err)
	}
}

func TestCleanupRejectsInvalidOrAmbiguousFilters(t *testing.T) {
	for _, q := range []url.Values{
		{"scope": {"site_access'; SELECT 1; --"}}, {"result": {"any OR 1=1"}},
		{"site_mode": {"domain"}, "domain": {"name'; DELETE FROM audit_events; --"}},
		{"site_mode": {"domain"}, "domain": {"127.0.0.1:80"}},
		{"site_mode": {"id"}, "site_id": {"1 OR true"}},
		{"site_mode": {"all"}, "site_id": {"2"}},
		{"retention": {"custom"}, "days": {"0"}}, {"retention": {"custom"}, "days": {"-4"}},
		{"retention": {"custom"}, "days": {"1; COMMIT;"}}, {"retention": {"7"}, "days": {"365"}},
	} {
		p, d, err := cleanupSQL(cleanupValues(q))
		if err == nil || p != "" || d != "" {
			t.Errorf("accepted invalid query: %v", q)
		}
	}
}

func TestCleanupPageGeneratesTextWithoutStore(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	c := console{renderer: renderer}
	admin := store.User{ID: 1, Role: "admin", Username: "owner"}
	for _, tc := range []struct {
		query   string
		status  int
		withSQL bool
	}{
		{"", 200, false}, {"?generate=1&scope=access_path", 200, true},
		{"?generate=1&site_mode=id&site_id=-1", 400, false},
	} {
		req := httptest.NewRequest("GET", "/audit/cleanup"+tc.query, nil)
		w := httptest.NewRecorder()
		c.auditCleanup(w, req, admin)
		html := w.Body.String()
		if w.Code != tc.status || strings.Contains(html, "DELETE FROM public.audit_events") != tc.withSQL ||
			!strings.Contains(html, `action="/audit/cleanup"`) || !strings.Contains(html, "psql -X") || strings.Contains(html, "homelab_gateway_dev") {
			t.Errorf("unexpected guide for %s, status %d", tc.query, w.Code)
		}
	}
	h, err := New(&store.Store{}, "http://home.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/audit/cleanup", nil))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?continue=%2Faudit%2Fcleanup" {
		t.Fatal("anonymous guide access")
	}
}
