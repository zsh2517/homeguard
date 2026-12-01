package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestSitePasswordProtection(t *testing.T) {
	var root [32]byte
	rand.Read(root[:])
	first, err := newPasswordKeys(root[:], 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := newPasswordKeys(root[:], 2)
	if err != nil {
		t.Fatal(err)
	}
	hash := first.fingerprint("same-password")
	if bytes.Equal(hash, other.fingerprint("same-password")) {
		t.Fatal("site lookup fingerprints collide")
	}
	firstSeal := first.aead.Seal(nil, nil, []byte("same-password"), hash)
	secondSeal := first.aead.Seal(nil, nil, []byte("same-password"), hash)
	if bytes.Equal(firstSeal, secondSeal) {
		t.Fatal("encryption reused nonce")
	}
	if _, err = other.aead.Open(nil, nil, firstSeal, hash); err == nil {
		t.Fatal("ciphertext accepted under another site key")
	}
	if _, err = first.aead.Open(nil, nil, firstSeal, first.fingerprint("different")); err == nil {
		t.Fatal("ciphertext accepted with wrong lookup hash")
	}
	plain, err := first.aead.Open(nil, nil, firstSeal, hash)
	if err != nil || string(plain) != "same-password" {
		t.Fatalf("decryption failed: %v", err)
	}
}

// Uses a dedicated fixture site and deletes it after the test, including its
// credentials and sessions. The supplied database must already be migrated.
func TestSitePasswordLifecycle(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set GATEWAY_STORE_TEST_DATABASE_URL to exercise migrated PostgreSQL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := Store{DB: db}
	ctx := context.Background()
	tag := fmt.Sprintf("pw-%d", time.Now().UnixNano())
	v := Site{Name: tag, PublicURL: "http://" + tag + ".test", UpstreamURL: "http://127.0.0.1", Enabled: true, Policy: "allowlist"}
	aliasHost := tag + "-alias.test"
	alias := "http://" + aliasHost + ":9008"
	v.Aliases = []string{alias}
	users, err := s.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) > 0 {
		v.AllowedUserIDs = []int64{users[0].ID}
	}
	if err = v.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	v, err = s.SaveSiteAPI(ctx, v, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	siteID := v.ID
	t.Cleanup(func() {
		if err := s.DeleteSite(ctx, siteID); err != nil {
			t.Error(err)
		}
	})
	if !v.UserAuth || v.PasswordAuth {
		t.Fatal("legacy create did not enable only account auth")
	}
	v.UserAuth = false
	v.PasswordAuth = true
	v.PublicURL = "https://" + v.Domain
	alias = "https://" + aliasHost + ":9443"
	v.Aliases = []string{alias}
	if err = v.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	v, err = s.SaveSite(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	v.Aliases = nil // Older clients omit this field even when editing a new-format site.
	v, err = s.SaveSiteAPI(ctx, v, nil, nil)
	if err != nil || v.UserAuth || !v.PasswordAuth {
		t.Fatalf("legacy update lost authentication flags: %v", err)
	}
	route, err := s.SiteByDomain(ctx, aliasHost)
	if err != nil || route.PublicURL != alias || route.ID != siteID {
		t.Fatalf("alias routing: %+v %v", route, err)
	}
	registered, err := s.SiteByID(ctx, siteID)
	if err != nil || registered.PublicURL != v.PublicURL || len(registered.Aliases) != 1 || registered.Aliases[0] != alias {
		t.Fatalf("OIDC address registration: %+v %v", registered, err)
	}
	conflict := Site{Name: tag + "-other", PublicURL: alias, UpstreamURL: "http://upstream", Policy: "public", Enabled: true}
	if err = conflict.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveSiteAPI(ctx, conflict, nil, nil); err == nil {
		t.Fatal("allowed two sites to use one hostname")
	}
	deny := false
	if _, err = s.SaveSiteAPI(ctx, v, &deny, &deny); !errors.Is(err, ErrBadInput) {
		t.Fatalf("empty private methods: %v", err)
	}

	p, err := s.CreateSitePassword(ctx, v.ID, "guest", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	sites, err := s.Sites(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, row := range sites {
		if row.ID == v.ID {
			found = true
			if row.ActivePasswordCount != 1 || len(row.Aliases) != 1 || row.Aliases[0] != alias {
				t.Fatalf("bad site summary: %+v", row)
			}
			if len(users) > 0 && (len(row.AllowedUsernames) != 1 || row.AllowedUsernames[0] != users[0].Username) {
				t.Fatalf("bad allowlist summary: %q", row.AllowedUsernames)
			}
		}
	}
	if !found {
		t.Fatal("missing list row")
	}
	password, err := s.RevealSitePassword(ctx, v.ID, p.ID)
	if err != nil || len(password) < 16 {
		t.Fatalf("generated secret unavailable: %v", err)
	}
	if _, err = s.RevealSitePassword(ctx, v.ID+1000000, p.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("wrong-site reveal: %v", err)
	}
	if _, err = s.CreateSitePassword(ctx, v.ID, "copy", password, nil); !errors.Is(err, ErrDuplicateSitePassword) {
		t.Fatalf("duplicate creation: %v", err)
	}
	key := tag
	open := func(want error) {
		t.Helper()
		if id, err := s.OpenPasswordSession(ctx, v.ID, password, key); !errors.Is(err, want) || (want == nil && id != p.ID) || (want != nil && id != 0) {
			t.Fatalf("open: got %v want %v", err, want)
		}
	}
	check := func(want error) {
		t.Helper()
		ok, user, method, err := s.CheckSiteSession(ctx, v.ID, key)
		if !errors.Is(err, want) || ok != (want == nil) || (err == nil && (method != "password" || user != "")) {
			t.Fatalf("check: %v, %q, %q, %v; want %v", ok, user, method, err, want)
		}
	}
	update := func(enabled bool, expiry *time.Time) {
		t.Helper()
		if err := s.UpdateSitePassword(ctx, v.ID, p.ID, p.Name, enabled, expiry); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.OpenPasswordSession(ctx, v.ID, "wrong", key); !errors.Is(err, ErrSitePasswordInvalid) {
		t.Fatalf("wrong password: %v", err)
	}
	open(nil)
	check(nil)
	update(false, nil)
	check(ErrSitePasswordDisabled)
	open(ErrSitePasswordDisabled)
	update(true, nil)
	check(sql.ErrNoRows)
	key += "2"
	open(nil)
	check(nil)
	past := time.Now().Add(-time.Hour)
	update(true, &past)
	check(ErrSitePasswordExpired)
	open(ErrSitePasswordExpired)
	update(true, nil)
	check(sql.ErrNoRows)
	key += "3"
	open(nil)
	check(nil)
	v.UserAuth = true
	v.PasswordAuth = false
	v.Aliases = []string{}
	if _, err = s.SaveSite(ctx, v); err != nil {
		t.Fatal(err)
	}
	check(sql.ErrNoRows)
	open(ErrPasswordAuthOff)
	if _, err = s.SiteByDomain(ctx, aliasHost); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted alias still routable: %v", err)
	}
	if err = s.DeleteSitePassword(ctx, v.ID, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RevealSitePassword(ctx, v.ID, p.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted reveal: %v", err)
	}
}
