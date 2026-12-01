package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestIdentityHeaderNames(t *testing.T) {
	h := IdentityHeaders{UID: IdentityHeader{Enabled: true}, Username: IdentityHeader{Name: "Remote-User"}}
	if err := h.normalize(); err != nil || h.UID.Name != "X-HOMEGUARD-UID" || !h.UID.Enabled || h.Username.Name != "Remote-User" {
		t.Fatalf("custom and default names: %+v, %v", h, err)
	}
	for _, name := range []string{
		"reMOTE-user", "x-homeguard-data", "Host", "Connection", "x-Forwarded-for", "Authorization", "Proxy-Connection", "CF-Connecting-IP", "True-Client-IP",
		"Content-Length", "Transfer-Encoding", "X-Auth\r\nFake", "X_Auth", " Foo ", "X.Auth", "TraILer", "Sec-Websocket-Key", "名", strings.Repeat("a", 128),
	} {
		copy := h
		copy.Email.Name = name
		if !errors.Is(copy.normalize(), ErrBadInput) {
			t.Errorf("accepted invalid custom header %q", name)
		}
	}
}

func TestIdentityHeaderStorage(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set GATEWAY_STORE_TEST_DATABASE_URL for the PostgreSQL identity-header regression")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s := Store{DB: db}
	name := fmt.Sprintf("headers-%d", time.Now().UnixNano())
	v := Site{Name: name, PublicURL: "http://" + name + ".test", UpstreamURL: "http://localhost", Policy: "public", Enabled: true}
	if err = v.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	v, err = s.SaveSite(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteSite(ctx, v.ID)
	defaults := DefaultIdentityHeaders()
	if v.IdentityHeaders == nil || *v.IdentityHeaders != defaults {
		t.Fatal("new sites should have forwarding off and all default header names")
	}
	var keyOne, keyTwo [32]byte
	rand.Read(keyOne[:])
	rand.Read(keyTwo[:])
	first, second := base64.RawURLEncoding.EncodeToString(keyOne[:]), base64.RawURLEncoding.EncodeToString(keyTwo[:])
	v.IdentityHeaderKey = first
	v.IdentityHeaders.Enabled = true
	v.IdentityHeaders.UID = IdentityHeader{Enabled: true, Name: "X-Remote-UID"}
	v, err = s.SaveSite(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if !v.IdentityHeaders.HasKey || v.IdentityHeaderKey != "" || bytes.Contains(v.identityKeyCipher, []byte(first)) || len(v.identityKeyCipher) <= len(first) {
		t.Fatal("site key was not sealed at rest")
	}
	routed, err := s.SiteByDomain(ctx, v.Domain)
	if err != nil || routed.IdentityHeaders.UID != v.IdentityHeaders.UID || !routed.IdentityHeaders.HasKey {
		t.Fatalf("routing did not load settings: %v", err)
	}
	encoded, err := json.Marshal(routed)
	if err != nil || bytes.Contains(encoded, []byte(first)) || bytes.Contains(encoded, []byte(base64.StdEncoding.EncodeToString(routed.identityKeyCipher))) {
		t.Fatal("secret exposed in site JSON")
	}
	// A legacy client omitting the entire feature must preserve both settings and key.
	v.IdentityHeaders = nil
	v, err = s.SaveSiteAPI(ctx, v, nil, nil)
	if err != nil || !v.IdentityHeaders.HasKey || v.IdentityHeaders.UID != routed.IdentityHeaders.UID {
		t.Fatalf("unrelated update reset settings: %v", err)
	}
	// Invalid input must roll back even edits made earlier in the site transaction.
	bad := v
	bad.Name += "-changed"
	bad.IdentityHeaderKey = "invalid"
	if _, err = s.SaveSite(ctx, bad); !errors.Is(err, ErrBadInput) {
		t.Fatalf("malformed key: %v", err)
	}
	bad.IdentityHeaderKey = second
	bad.ClearIdentityHeaderKey = true
	if _, err = s.SaveSite(ctx, bad); !errors.Is(err, ErrBadInput) {
		t.Fatalf("ambiguous key operation: %v", err)
	}
	stored, err := s.SiteByID(ctx, v.ID)
	if err != nil || stored.Name != name {
		t.Fatalf("partial settings update: %v", err)
	}
	v.IdentityHeaderKey = second
	v, err = s.SaveSite(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	if revealed, err := s.IdentityHeaderKey(ctx, v.ID); err != nil || revealed != second {
		t.Fatalf("reveal rotated key: %v", err)
	}
	if original, err := s.DataPlaneIdentityHeaderKey(ctx, routed); err != nil || original != first {
		t.Fatalf("in-flight route picked up new key: %v", err)
	}
	wrongSite := routed
	wrongSite.ID++
	if _, err = s.DataPlaneIdentityHeaderKey(ctx, wrongSite); err == nil {
		t.Fatal("ciphertext not bound to site")
	}
	v.ClearIdentityHeaderKey = true
	v, err = s.SaveSite(ctx, v)
	if err != nil || v.IdentityHeaders.HasKey {
		t.Fatalf("clear key: %v", err)
	}
	if clear, err := s.IdentityHeaderKey(ctx, v.ID); err != nil || clear != "" {
		t.Fatalf("cleared key still readable: %v", err)
	}
}
