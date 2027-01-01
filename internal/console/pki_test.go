package console

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/store"
)

func TestPKIPages(t *testing.T) {
	admin := store.User{Role: "admin"}
	item := describePKI(store.PKIItem{ID: 42, Kind: "ca", Name: "<inject>", Method: "imported", HasKey: true, Usable: true, NotAfter: time.Now().Add(time.Hour)})
	expect := func(body string, parts ...string) {
		t.Helper()
		for _, s := range parts {
			if !strings.Contains(body, s) {
				t.Errorf("PKI page missing %q", s)
			}
		}
	}
	for _, kind := range []string{"ca", "client", "trust", "server"} {
		d := pkiData(kind, admin)
		d["items"] = []pkiRow{item}
		expect(renderCertificate(t, "pki.html", d), "/pki/"+kind+"/42", "查看证书链", "&lt;inject&gt;")
		d["create"], d["upload"] = true, true
		body := renderCertificate(t, "pki.html", d)
		expect(body, `name="mode" value="import"`, `name="chain"`, `data-pki-file="chain"`, `action="/pki/`+kind+`"`)
		if strings.Contains(body, `name="key"`) != (kind != "trust") {
			t.Errorf("wrong private key field for %s", kind)
		}
		if kind != "trust" {
			d["upload"] = false
			d["issuers"] = []pkiRow{item}
			d["ca_id"] = item.ID
			body = renderCertificate(t, "pki.html", d)
			expect(body, `name="subject"`, `name="days"`, `name="mode" value="issue"`)
			if kind != "ca" {
				expect(body, `value="42" selected`)
			} else if strings.Contains(body, `name="ca_id"`) {
				t.Fatal("root form allows selecting a parent")
			}
		}
		d["create"] = false
		d["path"] = "/pki/" + kind + "/42"
		d["item"] = item
		d["can_append"] = true
		d["chain"] = store.PKIDetail{Provided: 1, Problem: "缺少上级证书", Chain: []store.PKIChainNode{
			{Subject: "CN=leaf", Issuer: "CN=Issuer", Provided: true, Fingerprint: "ABA321"},
			{Subject: "CN=Issuer", Issuer: "CN=Root", Links: []store.PKILink{{ID: 43, Kind: "ca", Name: "上级证书"}}},
		}, References: []store.PKIReference{{NodeID: 11, Purpose: "trust", Name: "Demo"}}}
		body = renderCertificate(t, "pki.html", d)
		expect(body, "CN=leaf", "CN=Issuer", "ABA321", "自动补链", "当前证书", "缺少上级证书", "/pki/ca/43", "/pki/"+kind+"/42/public", "/pki/"+kind+"/42/append", "显式信任", "/l4?cert_id=42&amp;node_id=11")
		if strings.Contains(body, "/42/delete") {
			t.Fatal("deletable while referenced")
		}
	}
	manual := describeCertificate(store.Certificate{ID: 77, Method: "local", Kind: "fixed", NotAfter: &item.NotAfter, Status: "ready"}, time.Now())
	body := renderCertificate(t, "certificate.html", map[string]any{"cert": manual, "staging": false})
	expect(body, "CA 签发", "/pki/server/77")
	if strings.Contains(body, "/77/retry") {
		t.Fatal("manual identity offered ACME renewal")
	}
	view := describeCertificate(store.Certificate{ID: 78, Method: "imported", Kind: "wildcard", NotAfter: &item.NotAfter, Status: "ready", PublicOnly: true}, time.Now())
	body = renderCertificate(t, "certificate.html", map[string]any{"cert": view, "staging": false})
	expect(body, "仅公开证书", "/pki/server/78")
	if view.Usable || strings.Contains(body, "/78/nodes") {
		t.Fatal("public only identity export offered")
	}
}

func TestPKIFormProtection(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	c := console{store: &store.Store{}, renderer: renderer}
	mux := http.NewServeMux()
	c.registerPKI(mux)
	for _, route := range []string{"/pki/ca", "/pki/server/new", "/pki/trust/3", "/pki/client/5/public"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
			t.Fatalf("%s missing authentication, got %d", route, w.Code)
		}
	}
	for _, route := range []string{"/pki/client", "/pki/server", "/pki/trust", "/pki/ca", "/pki/ca/1/default", "/pki/client/1/append", "/pki/ca/1/delete"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", route, strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("missing CSRF guard at %s (%d)", route, w.Code)
		}
	}
	// A disabled store rejects an upload before saving. A failed form never
	// echoes either text field, even if the private key was pasted in both.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/pki/server", nil)
	r.SetPathValue("kind", "server")
	r.PostForm = url.Values{"name": {"bad cert"}, "mode": {"import"}, "key": {"do-not-render-key"}, "chain": {"do-not-render-bundle"}}
	c.pkiCreate(w, r, store.User{Role: "admin"})
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "do-not-render") || !strings.Contains(w.Body.String(), "bad cert") {
		t.Fatal("unsafe upload error page", w.Code)
	}
}
