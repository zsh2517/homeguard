package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNormalizeEmail(t *testing.T) {
	values := []string{" User+Home@Example.COM ", "second@HOME", "user+home@example.com"}
	got, err := normalizedEmails(values)
	if err != nil || !slices.Equal(got, []string{"second@home", "user+home@example.com"}) {
		t.Fatalf("canonical emails = %q, %v", got, err)
	}
	for _, value := range []string{"", "name", "a@home,b@home", "Alice <a@home>", "a@home (Alice)", "a@home\nb@home", strings.Repeat("a", 250) + "@home"} {
		if _, err := NormalizeEmail(value); !errors.Is(err, ErrInvalidEmail) {
			t.Errorf("accepted invalid mailbox %q", value)
		}
	}
}

// A request may pass the HTTP authorization check just before an administrator
// resets the password. That request must not finish changing login identities.
func TestEmailChangeRechecksSession(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set GATEWAY_STORE_TEST_DATABASE_URL to exercise migrated PostgreSQL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	s := &Store{DB: db}
	hash, err := HashPassword("mail-session-check")
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.SaveUser(ctx, User{Username: fmt.Sprintf("mail-session-%d", time.Now().UnixNano()), Role: "user", Enabled: true}, hash)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.DeleteUser(ctx, user.ID); err != nil {
			t.Error(err)
		}
	}()
	_, token, err := s.Login(ctx, user.Username, "mail-session-check")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/profile/emails", nil)
	r.AddCookie(&http.Cookie{Name: ControlCookie, Value: token})
	_, sid, err := s.ControlSession(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	authorized := WithControlSession(ctx, sid)
	if _, err = s.SaveUser(ctx, user, hash); err != nil {
		t.Fatal(err)
	}
	if err = s.SetOwnEmails(authorized, user.ID, []string{user.Username + "@example.com"}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked session setting login email: %v", err)
	}
	if emails, err := s.UserEmails(ctx, user.ID); err != nil || len(emails) != 0 {
		t.Fatalf("emails after rejected change: %v %v", emails, err)
	}
}
