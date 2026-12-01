package clientip

import (
	"net/http/httptest"
	"testing"
)

func TestTrustedClientAddress(t *testing.T) {
	const ranges = "127.0.0.1\n10.8.0.0/16\n2001:db8:1::/48"
	tests := []struct {
		name, mode, peer, header string
		values                   []string
		want                     string
	}{
		{"direct", "direct", "127.0.0.1:8080", "X-Forwarded-For", []string{"198.51.100.2"}, "127.0.0.1"},
		{"untrusted peer", "xff", "192.0.2.1:44", "X-Forwarded-For", []string{"198.51.100.2"}, "192.0.2.1"},
		{"multi hop and lines", "xff", "127.0.0.1:44", "X-Forwarded-For", []string{"junk, 198.51.100.2:455", "2001:db8:1::10, 10.8.0.1"}, "198.51.100.2"},
		{"trusted suffix ends at unknown proxy", "xff", "127.0.0.1:44", "X-Forwarded-For", []string{"198.51.100.2, 192.0.2.10, 10.8.0.4"}, "192.0.2.10"},
		{"invalid trusted suffix", "xff", "[2001:db8:1::1]:80", "X-Forwarded-For", []string{"198.51.100.2, unknown, 10.8.0.4"}, "2001:db8:1::1"},
		{"missing header", "xff", "127.0.0.1:80", "X-Forwarded-For", nil, "127.0.0.1"},
		{"chain inside lan", "xff", "127.0.0.1:80", "X-Forwarded-For", []string{"10.8.0.4, 10.8.0.2"}, "10.8.0.4"},
		{"IPv6 single header", "real_ip", "127.0.0.1:3", "X-Real-IP", []string{"[2001:db8::75]:834"}, "2001:db8::75"},
		{"single header cannot be a list", "real_ip", "127.0.0.1:3", "X-Real-IP", []string{"192.0.2.2, 192.0.2.3"}, "127.0.0.1"},
		{"duplicate header", "cloudflare", "127.0.0.1:3", "CF-Connecting-IP", []string{"192.0.2.2", "192.0.2.3"}, "127.0.0.1"},
		{"cloudflare v6", "cloudflare", "[::ffff:127.0.0.1]:900", "CF-Connecting-IP", []string{"2001:db8::77"}, "2001:db8::77"},
		{"other header ignored", "cloudflare", "127.0.0.1:443", "X-Real-IP", []string{"198.51.100.2"}, "127.0.0.1"},
		{"untrusted cf peer", "cloudflare", "172.16.0.2:443", "CF-Connecting-IP", []string{"198.51.100.2"}, "172.16.0.2"},
		{"IPv6 zone rejected", "xff", "127.0.0.1:443", "X-Forwarded-For", []string{"fe80::2%local"}, "127.0.0.1"},
		{"IPv6 link-local peer", "direct", "[fe80::1%eth0]:443", "", nil, "fe80::1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParsePolicy(tc.mode, ranges)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "http://test.example/", nil)
			r.RemoteAddr = tc.peer
			for _, v := range tc.values {
				r.Header.Add(tc.header, v)
			}
			r = p.Request(r)
			if got := FromRequest(r).String(); got != tc.want || r.RemoteAddr != tc.peer {
				t.Fatalf("got client %s and peer %s, want %s and %s", got, r.RemoteAddr, tc.want, tc.peer)
			}
		})
	}
}

func TestParseProxyPolicy(t *testing.T) {
	p, err := ParsePolicy("xff", "127.0.0.1\n::ffff:127.0.0.1/128\n10.10.11.39/24\n::1")
	if err != nil || p.Ranges() != "127.0.0.1/32\n10.10.11.0/24\n::1/128" {
		t.Fatalf("unexpected normalized proxies %q (%v)", p.Ranges(), err)
	}
	for _, tc := range []struct{ mode, ranges string }{{"xff", ""}, {"unsupported", "127.0.0.1"}, {"cloudflare", "127.0.0.1/33"}, {"real_ip", "127.0.0.1:3000"}, {"xff", "fe80::1%lan"}} {
		if _, err := ParsePolicy(tc.mode, tc.ranges); err == nil {
			t.Errorf("accepted %q/%q", tc.mode, tc.ranges)
		}
	}
}
