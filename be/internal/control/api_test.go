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
