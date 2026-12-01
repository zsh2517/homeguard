package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/store"
)

type admissionStub struct {
	version  json.RawMessage
	err      error
	requests []nodeRequest
	reply    nodeReply
}

func (s *admissionStub) Authorization() (json.RawMessage, error) { return s.version, s.err }
func (s *admissionStub) Call(_ context.Context, p []byte) ([]byte, error) {
	var req nodeRequest
	if err := json.Unmarshal(p, &req); err != nil {
		return nil, err
	}
	s.requests = append(s.requests, req)
	return json.Marshal(s.reply)
}

func TestNodeAdmissionRevocationLeaseAndSiteBinding(t *testing.T) {
	stub := &admissionStub{version: json.RawMessage("1")}
	stub.reply = nodeReply{State: "allow", Revision: stub.version, Status: 200, ValidFor: time.Hour, Principal: &store.SitePrincipal{Method: "account", UID: 7, Username: "ada"}}
	a := NewNodeAdmission(stub)
	site := store.Site{ID: 9, Domain: "vault.test", PublicURL: "http://vault.test", Policy: "allowlist", UserAuth: true, Enabled: true}
	raw := randomValue()
	get := func(v store.Site) (*store.SitePrincipal, int) {
		r := httptest.NewRequest("GET", v.PublicURL+"/item?q=private", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: raw})
		w := httptest.NewRecorder()
		return a.Admit(w, r, v), w.Code
	}
	for i := 0; i < 2; i++ {
		if p, _ := get(site); p == nil || p.UID != 7 {
			t.Fatal("missing verified principal")
		}
	}
	if len(stub.requests) != 1 || stub.requests[0].URI != "" {
		t.Fatal("ordinary traffic sent unnecessary data to the control server")
	}
	other := site
	other.ID++
	other.Domain = "other.test"
	other.PublicURL = "http://other.test"
	stub.reply.State = "missing"
	if p, status := get(other); p != nil || status != http.StatusSeeOther {
		t.Fatal("a credential was reused across sites")
	}
	stub.err = errors.New("expired node lease")
	if p, status := get(site); p != nil || status != http.StatusServiceUnavailable {
		t.Fatal("stale node lease accepted an existing credential")
	}
	stub.err = nil
	stub.version = json.RawMessage("2")
	stub.reply.State = "deny"
	if p, status := get(site); p != nil || status != http.StatusSeeOther || len(stub.requests) != 3 {
		t.Fatal("revoked credential recovered from cache")
	}
}

func TestNodeAdmissionRespectsCredentialExpiry(t *testing.T) {
	s := &admissionStub{version: json.RawMessage("1")}
	s.reply = nodeReply{Status: 200, State: "allow", Principal: &store.SitePrincipal{Method: "password"}, ValidFor: -time.Second, Revision: s.version}
	a := NewNodeAdmission(s)
	site := store.Site{ID: 7, Domain: "p.test", PublicURL: "http://p.test", Enabled: true, Policy: "allowlist", PasswordAuth: true}
	r := httptest.NewRequest("GET", "http://p.test/", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: randomValue()})
	if p := a.Admit(httptest.NewRecorder(), r, site); p != nil {
		t.Fatal("expired credential accepted")
	}
}

func TestNodeAdmissionSendsOnlyLoginAndSelectedAuditFields(t *testing.T) {
	s := &admissionStub{version: json.RawMessage("1"), reply: nodeReply{Status: http.StatusNoContent}}
	a := NewNodeAdmission(s)
	v := store.Site{ID: 7, Domain: "p.test", PublicURL: "http://p.test", Enabled: true, Policy: "public", AccessLogMode: "brief"}
	r := httptest.NewRequest("POST", "http://p.test/upload?client=private", strings.NewReader("never forward business data to control"))
	r.Header.Set("Authorization", "upstream-only")
	r.AddCookie(&http.Cookie{Name: "application_session", Value: "upstream-only"})
	if p := a.Admit(httptest.NewRecorder(), r, v); p == nil || p.Method != "anonymous" {
		t.Fatal("public route rejected")
	}
	event := s.requests[0]
	if event.Action != "access" || event.URI != "/" || len(event.Form) != 0 || len(event.Cookies) != 0 || event.Access.Method != "public" {
		t.Fatal("brief audit exposed request data")
	}
	v.AccessLogMode = "detailed"
	a.Admit(httptest.NewRecorder(), r, v)
	event = s.requests[1]
	if event.URI != "/upload?client=private" || event.Method != "POST" || len(event.Form) > 0 || len(event.Cookies) > 0 {
		t.Fatal("incorrect detailed audit")
	}
	v.AccessLogMode = "off"
	a.Admit(httptest.NewRecorder(), r, v)
	if len(s.requests) != 2 {
		t.Fatal("unexpected call while access logging is off")
	}

	r = httptest.NewRequest("POST", "http://p.test"+loginPath, strings.NewReader("password=demo"))
	r.Header.Set("Origin", "http://other.test")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: siteCSRF, Value: "site-form"})
	r.AddCookie(&http.Cookie{Name: "gw_control", Value: "must-not-cross"})
	s.reply = nodeReply{Status: 403, Body: []byte("declined")}
	w := httptest.NewRecorder()
	if p := a.Admit(w, r, v); p != nil || w.Code != 403 || w.Body.String() != "declined" {
		t.Fatal("login response not preserved")
	}
	msg := s.requests[2]
	if len(msg.Cookies) != 1 || msg.Cookies[siteCSRF] != "site-form" || msg.Form == nil || msg.Origin != "http://other.test" || msg.FetchSite != "cross-site" {
		t.Fatal("incorrect site login envelope")
	}
}
