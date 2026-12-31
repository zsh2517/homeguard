package control

import (
	"net/http/httptest"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestAPIRequiresControlSession(t *testing.T) {
	api := New(&store.Store{}, "gateway.home")
	for _, tc := range []struct{ method, path string }{{"GET", "/api/me"}, {"GET", "/api/users"}, {"GET", "/api/sites"}, {"PUT", "/api/users/1"}, {"DELETE", "/api/sites/2"}} {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != 401 {
			t.Fatalf("%s %s = %d", tc.method, tc.path, w.Code)
		}
	}
}
func TestRejectsCrossOriginMutation(t *testing.T) {
	r := httptest.NewRequest("POST", "http://gateway.home/api/login", strings.NewReader("{}"))
	r.Header.Set("Origin", "http://nas.home")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	New(&store.Store{}, "gateway.home").ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("cross-origin login = %d", w.Code)
	}
}

func TestSiteAPIRejectsInvalidCachePolicies(t *testing.T) {
	a := api{store: &store.Store{}, controlDomain: "gateway.home"}
	for _, policy := range []string{
		`{"mode":"force"}`,
		`{"mode":"follow","rules":[{"pattern":"[","mode":"force"}]}`,
		`{"mode":"media","rules":[{"pattern":"^/","mode":"custom","max_age":-1}]}`,
	} {
		body := `{"name":"site","public_url":"https://site.test","upstream_url":"http://localhost","cache_policy":` + policy + `}`
		r := httptest.NewRequest("POST", "/api/sites", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.saveSite(w, r)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "缓存") {
			t.Fatalf("policy %s returned %d, %s", policy, w.Code, w.Body.String())
		}
	}
}
