package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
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
