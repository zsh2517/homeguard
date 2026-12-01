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
	if err = v.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	v, err = s.SaveSiteAPI(ctx, v, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.DeleteSite(ctx, v.ID); err != nil {
			t.Error(err)
		}
	})
	if !v.UserAuth || v.PasswordAuth {
		t.Fatal("legacy create did not enable only account auth")
	}
	v.UserAuth = false
	v.PasswordAuth = true
	v, err = s.SaveSite(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	v, err = s.SaveSiteAPI(ctx, v, nil, nil)
	if err != nil || v.UserAuth || !v.PasswordAuth {
		t.Fatalf("legacy update lost authentication flags: %v", err)
	}
	deny := false
	if _, err = s.SaveSiteAPI(ctx, v, &deny, &deny); !errors.Is(err, ErrBadInput) {
		t.Fatalf("empty private methods: %v", err)
	}

	p, err := s.CreateSitePassword(ctx, v.ID, "guest", "", nil)
	if err != nil {
		t.Fatal(err)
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
	if _, err = s.SaveSite(ctx, v); err != nil {
		t.Fatal(err)
	}
	check(sql.ErrNoRows)
	open(ErrPasswordAuthOff)
	if err = s.DeleteSitePassword(ctx, v.ID, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RevealSitePassword(ctx, v.ID, p.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted reveal: %v", err)
	}
}
