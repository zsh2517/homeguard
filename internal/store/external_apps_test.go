package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestExternalRedirectRegistration(t *testing.T) {
	if err := validateExternalURIs([]string{"https://app.example/private/cb?tenant=one", "http://[::1]:8080/callback"}); err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{"//bad.example/cb", "/cb", "javascript:alert(1)", "https://example.org/#", "https://name@example.org/cb", "https://*.example.org", "https://example.org:99999/cb", `https://example.org\evil/cb`} {
		if err := validateExternalURIs([]string{uri}); !errors.Is(err, ErrBadInput) {
			t.Errorf("accepted invalid callback %q", uri)
		}
	}
}

func TestExternalAppIdentityAndRevocation(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set GATEWAY_STORE_TEST_DATABASE_URL to exercise migrated PostgreSQL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := Store{DB: db}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	username := fmt.Sprintf("external-%d", time.Now().UnixNano())
	hash, err := HashPassword("fixture-external-login")
	if err != nil {
		t.Fatal(err)
	}
	user := func() User {
		u, err := s.SaveUser(ctx, User{Username: username, Enabled: true, Role: "user"}, hash)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	first := user()
	create := func(source, kind string) (ExternalApp, string) {
		t.Helper()
		a, secret, err := s.CreateExternalApp(ctx, ExternalApp{Name: username, ClientType: kind, SubjectSource: source, ConsentPolicy: "first", Enabled: true, AllUsers: true, RedirectURIs: []string{"https://app.test/callback"}})
		if err != nil {
			t.Fatal(err)
		}
		return a, secret
	}
	sub := func(a ExternalApp) string {
		t.Helper()
		got, err := s.ExternalSubject(ctx, a.ClientID, first.ID)
		if err != nil || got == "" {
			t.Fatalf("subject %s, error %v", a.SubjectSource, err)
		}
		return got
	}
	numeric, _ := create("id", "public")
	if got := sub(numeric); got != strconv.FormatInt(first.ID, 10) {
		t.Fatalf("numeric subject: %q", got)
	}
	instance, _ := create("instance", "public")
	anotherInstance, _ := create("instance", "public")
	if sub(instance) != sub(anotherInstance) {
		t.Fatal("instance subjects differ")
	}
	a, secret := create("app", "confidential")
	b, _ := create("app", "public")
	pairwise := sub(a)
	if !strings.HasPrefix(a.ClientID, "ext_") || pairwise != sub(a) || pairwise == sub(b) || pairwise == sub(instance) {
		t.Fatal("incorrect app subject namespace")
	}
	old, err := s.ExternalApp(ctx, a.ClientID)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(old.SecretHash), []byte(secret)) != nil {
		t.Fatal("confidential client secret not verifiable")
	}
	replacement, err := s.RotateExternalAppSecret(ctx, a.ClientID)
	rotated, err2 := s.ExternalApp(ctx, a.ClientID)
	if err != nil || err2 != nil || bcrypt.CompareHashAndPassword([]byte(rotated.SecretHash), []byte(secret)) == nil || bcrypt.CompareHashAndPassword([]byte(rotated.SecretHash), []byte(replacement)) != nil {
		t.Fatal("secret rotation failed")
	}
	if err := s.SaveExternalConsent(ctx, a.ClientID, first.ID, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	covered := func(expected bool, scopes ...string) {
		t.Helper()
		ok, err := s.ExternalConsentCovers(ctx, a.ClientID, first.ID, scopes)
		if err != nil || ok != expected {
			t.Fatalf("consent covers %v: %v %v", scopes, ok, err)
		}
	}
	covered(true, "openid")
	covered(false, "openid", "profile")
	if err := s.SaveExternalConsent(ctx, a.ClientID, first.ID, []string{"profile"}); err != nil {
		t.Fatal(err)
	}
	covered(true, "openid", "profile")
	a.AllUsers = false
	if err := s.UpdateExternalApp(ctx, a); err != nil {
		t.Fatal(err)
	}
	covered(false, "openid")
	if _, err := s.ExternalSubject(ctx, a.ClientID, first.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked subject: %v", err)
	}
	a.AllowedUserIDs = []int64{first.ID}
	if err := s.UpdateExternalApp(ctx, a); err != nil {
		t.Fatal(err)
	}
	covered(false, "openid")
	if sub(a) != pairwise {
		t.Fatal("re-allowing the user changed their pairwise subject")
	}
	a.AllUsers, a.AllowedUserIDs = true, nil
	if err := s.UpdateExternalApp(ctx, a); err != nil {
		t.Fatal(err)
	}
	a, err = s.ExternalApp(ctx, a.ClientID)
	if err != nil || !a.AllUsers || len(a.AllowedUserIDs) != 1 || a.AllowedUserIDs[0] != first.ID {
		t.Fatalf("all-users mode lost the saved selection: %v", err)
	}
	a.AllUsers = false
	if err := s.UpdateExternalApp(ctx, a); err != nil {
		t.Fatal(err)
	}
	if allowed, err := s.ExternalAppAllowed(ctx, a.ClientID, first.ID); err != nil || !allowed {
		t.Fatalf("previously selected user lost access: %v", err)
	}
	a.SubjectSource = "id"
	if err := s.UpdateExternalApp(ctx, a); err == nil {
		t.Fatal("changed immutable subject type")
	}
	if err := s.DeleteExternalApp(ctx, a.ClientID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExternalApp(ctx, a.ClientID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted client: %v", err)
	}
	byName, _ := create("username", "public")
	if sub(byName) != username {
		t.Fatal("unexpected username subject")
	}
	if err := s.DeleteUser(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	second := user()
	ok, err := s.ExternalAppAllowed(ctx, byName.ClientID, second.ID)
	if err != nil || ok {
		t.Fatalf("reused username considered eligible: %v %v", ok, err)
	}
	if _, err := s.ExternalSubject(ctx, byName.ClientID, second.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("subject reassigned to new account: %v", err)
	}
	newApp, _ := create("username", "public")
	if ok, err := s.ExternalAppAllowed(ctx, newApp.ClientID, second.ID); err != nil || ok {
		t.Fatalf("username reused across issuer: %t %v", ok, err)
	}
	username = strconv.FormatInt(time.Now().UnixNano(), 10)
	numericName := user()
	if got, err := s.ExternalSubject(ctx, newApp.ClientID, numericName.ID); err != nil || got != "user:"+username {
		t.Fatalf("numeric username subject: %q, %v", got, err)
	}
}
