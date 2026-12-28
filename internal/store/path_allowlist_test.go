package store

import (
	"net/url"
	"strings"
	"testing"
)

func TestPathAllowlistNormalization(t *testing.T) {
	raw := "\r\n^/api/member/pricing$\r\n\t\r^/assets/\n\\.css$\n"
	const want = "^/api/member/pricing$\n^/assets/\n\\.css$"
	if got, err := NormalizePathAllowlist(raw); err != nil || got != want {
		t.Fatalf("normalized rules = %q, %v", got, err)
	}
	for _, tt := range []struct{ raw, message string }{
		{"^/pub$\n\r\n[secret", "第 3 行"},
		{"^/\r\n(?=abc)", "第 2 行"},
		{"/foo\x00", "第 1 行"},
		{strings.Repeat("a", 1025), "第 1 行"},
		{strings.Repeat("^/a\n", 129), "128"},
		{strings.Repeat(" ", (64<<10)+1), "64 KiB"},
	} {
		got, err := NormalizePathAllowlist(tt.raw)
		if err == nil || got != "" || !strings.Contains(err.Error(), tt.message) || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid list produced %q, %v, want %s", got, err, tt.message)
		}
	}
}

func TestPathAllowlistMatchesOnlyRequestPath(t *testing.T) {
	v := Site{PathAllowlist: "^/$\r\n^/api/member/pricing$\n^/公开/\n\\.css$\n/status/\n^/file name$"}
	if err := v.PreparePathAllowlist(); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		uri  string
		want bool
	}{
		{"/?cycle=monthly", true},
		{"/api/member/pricing?cycle=monthly", true},
		{"/api/member/pricing/", false},
		{"/API/member/pricing", false},
		{"/foo/api/member/pricing", false},
		{"/private?name=/api/member/pricing", false},
		{"/foo?x=.css", false},
		{"/foo/status/1", true},
		{"/static/main.css", true},
		{"/static/mainXcss", false},
		{"/%E5%85%AC%E5%BC%80/a", true},
		{"/file%20name", true},
	} {
		u, err := url.ParseRequestURI(tt.uri)
		if err != nil {
			t.Fatal(err)
		}
		if got := v.AllowsPath(u); got != tt.want {
			t.Errorf("AllowsPath(%q) = %t, want %t", tt.uri, got, tt.want)
		}
	}
}

func TestPathAllowlistFailsClosed(t *testing.T) {
	v := Site{PathAllowlist: "^/"}
	if err := v.PreparePathAllowlist(); err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{"/foo//bar", "/foo/../private", "/foo/./bar", "/foo/%2e%2E/private",
		"/foo%2fprivate", "/foo%2Fprivate", "/foo%5Cprivate", "/foo/%252e%252e/private",
		"/foo/..;a/private", "/foo%3fbar", "/foo%23bar", "/foo%00bar", "/foo%FFbar"} {
		u, err := url.ParseRequestURI(uri)
		if err != nil {
			t.Fatal(err)
		}
		if v.AllowsPath(u) {
			t.Errorf("ambiguous path %q got public access", uri)
		}
	}
	if v.AllowsPath(&url.URL{Path: "relative"}) {
		t.Fatal("only absolute paths should match")
	}
	u := &url.URL{Path: "/private"}
	for _, raw := range []string{"", "  \n\r\n", "^/\n[", "^/new$"} {
		changed := v
		changed.PathAllowlist = raw
		if changed.AllowsPath(u) {
			t.Fatal("stale compiled rules or a partial list granted access")
		}
	}
	v.IsControl = true
	if v.PreparePathAllowlist() == nil || v.AllowsPath(u) {
		t.Fatal("control plane must not use path allowlists")
	}
}
