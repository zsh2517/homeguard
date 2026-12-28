package identity

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
)

func TestPathAllowlistAdmission(t *testing.T) {
	site := store.Site{ID: 4, Enabled: true, Policy: "authenticated", UserAuth: true,
		PublicURL: "https://app.test", PathAllowlist: "^/pricing$\n^/hooks/"}
	for _, tc := range []struct {
		method, target string
		status         int
	}{
		{"GET", "/pricing?cycle=monthly", 200},
		{"HEAD", "/pricing", 200},
		{"POST", "/hooks/payment", 200},
		{"GET", "/pricing-private", 303},
		{"GET", "/private?redirect=/pricing", 303},
		{"POST", "/hooks/../private", 401},
	} {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, site.PublicURL+tc.target, nil)
			rec := httptest.NewRecorder()
			w, r := accesslog.Observe(rec, r, time.Now(), true)
			var event audit.Event
			got := admitRequest(w, r, site, func(string) (bool, store.SitePrincipal, error) {
				t.Fatal("attempted to verify a missing credential")
				return false, store.SitePrincipal{}, nil
			}, func(_ *http.Request, _ store.Site, e audit.Event) { event = e })
			entry := w.Finish(false)
			if rec.Code != tc.status || (got != nil) != (tc.status == 200) {
				t.Fatalf("status %d, principal %v", rec.Code, got)
			}
			if got == nil {
				if event.Reason != "authentication_required" || entry.AuthResult != "failure" {
					t.Fatal("nonmatching path did not use regular authentication")
				}
				return
			}
			if got.Method != "anonymous" || event.Reason != "path_allowlist" || entry.Reason != event.Reason ||
				entry.AuthMethod != "public" || entry.AuthResult != "success" || entry.SessionRef != "" {
				t.Fatal("incorrect audit event or access log for anonymous public request")
			}
		})
	}
}

func TestPathAllowlistOptionalVerifiedIdentity(t *testing.T) {
	site := store.Site{Policy: "allowlist", UserAuth: true, PathAllowlist: "^/api$",
		IdentityHeaders: &store.IdentityHeaders{Enabled: true}}
	for _, valid := range []bool{false, true} {
		r := httptest.NewRequest("GET", "/api", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: randomValue()})
		p := admitRequest(httptest.NewRecorder(), r, site, func(string) (bool, store.SitePrincipal, error) {
			if valid {
				return true, store.SitePrincipal{UID: 7, Username: "ada", Method: "account"}, nil
			}
			return false, store.SitePrincipal{UID: 8, Method: "account"}, sql.ErrNoRows
		}, func(*http.Request, store.Site, audit.Event) {})
		if p == nil || (valid && (p.UID != 7 || p.Method != "account")) || (!valid && (p.UID != 0 || p.Method != "anonymous")) {
			t.Fatal("only a verified identity may be sent to the upstream")
		}
	}
}

func TestPathAllowlistCannotOverrideGateway(t *testing.T) {
	link := &admissionStub{version: json.RawMessage("1"), reply: nodeReply{Status: http.StatusNoContent}}
	node := NewNodeAdmission(link)
	site := store.Site{ID: 1, Enabled: true, Policy: "allowlist", PathAllowlist: ".*", AccessLogMode: "detailed"}
	visit := func(path string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		p := node.Admit(w, httptest.NewRequest("GET", "https://app.test"+path, nil), site)
		if w.Code != status || (p != nil) != (status == 200) {
			t.Fatalf("unexpected admission for %s: status=%d, principal=%v", path, w.Code, p)
		}
	}
	visit("/open", 200)
	if len(link.requests) != 1 || link.requests[0].Action != "access" || link.requests[0].Access.Reason != "path_allowlist" {
		t.Fatal("allowlisted access should still be audited")
	}
	for _, path := range []string{loginPath, accountPath, CallbackPath} {
		visit(path, 204)
		if link.requests[len(link.requests)-1].Action != "login" {
			t.Fatal("gateway endpoint reached upstream")
		}
	}
	link.err = errors.New("lease expired")
	visit("/open", 503)
	site.Enabled = false
	visit("/open", 404)
}
