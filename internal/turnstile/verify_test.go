package turnstile

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestSiteverifyResponse(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		status        int
		want          error
	}{
		{"success", `{"success":true,"hostname":"home.test","action":"login"}`, 200, nil},
		{"another host", `{"success":true,"hostname":"other.test","action":"login"}`, 200, ErrChallenge},
		{"another operation", `{"success":true,"hostname":"home.test","action":"registration"}`, 200, ErrChallenge},
		{"used token", `{"success":false,"error-codes":["timeout-or-duplicate"]}`, 200, ErrChallenge},
		{"secret rejected", `{"success":false,"error-codes":["invalid-input-secret"]}`, 200, errSiteverify},
		{"unavailable", "", 502, errSiteverify},
		{"unreadable", "{}", 503, errSiteverify},
		{"malformed JSON", "{", 200, errSiteverify},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.FormValue("secret") != "fixture-key" || r.FormValue("response") != "token" || r.FormValue("remoteip") != "2001:db8::42" {
					t.Error("invalid Siteverify request")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.payload)
			}))
			defer server.Close()
			err := verify(context.Background(), server.Client(), server.URL, "fixture-key", "token", "Home.test:18447", Login, netip.MustParseAddr("2001:db8::42"))
			if !errors.Is(err, tc.want) {
				t.Errorf("verification returned %v, want %v", err, tc.want)
			}
		})
	}
}
