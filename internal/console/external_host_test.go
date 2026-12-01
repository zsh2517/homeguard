package console

import (
	"net/url"
	"testing"
)

func TestExternalCallbackHost(t *testing.T) {
	for _, tc := range []struct {
		origin, host string
		want         bool
	}{
		{"http://home:80", "HOME", true}, {"http://home", "home:80", true},
		{"http://home:080", "home", true}, {"http://home:8080", "home:8080", true},
		{"http://home:8080", "home", false}, {"http://home", "home:8080", false},
		{"http://home:8080", "home:8081", false}, {"http://home:80", "alias", false},
		{"http://[::1]:80", "[::1]", true}, {"http://[::1]", "[::1]:80", true},
		{"http://[::1]:8080", "[::1]:8081", false}, {"http://[::1]", "::1", false},
		{"https://home:443", "home", true}, {"https://home", "home:80", false},
	} {
		t.Run(tc.origin+"_"+tc.host, func(t *testing.T) {
			origin, err := url.Parse(tc.origin)
			if err != nil {
				t.Fatal(err)
			}
			if got := matchesExternalHost(origin, tc.host); got != tc.want {
				t.Errorf("host match = %t; want %t", got, tc.want)
			}
			if origin.String() != tc.origin {
				t.Fatalf("configured callback origin changed to %s", origin)
			}
		})
	}
}
