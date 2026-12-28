package console

import (
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestProxyExportControlSiteDefault(t *testing.T) {
	sites := []store.Site{{ID: 1, IsControl: true}, {ID: 2}}
	rows, selected, err := proxyExportSelection(sites, nil, true)
	if err != nil || len(rows) != 2 || rows[0].Checked || !rows[1].Checked || len(selected) != 1 || selected[0].ID != 2 {
		t.Fatal("disabled control route would replace an existing front proxy")
	}
	sites[0].Enabled = true
	if _, selected, err = proxyExportSelection(sites, nil, true); err != nil || len(selected) != 2 {
		t.Fatal("enabled control route missing from export")
	}
}

func TestRenderNodeProxyConfigPresets(t *testing.T) {
	sites := []store.Site{
		{ID: 1, PublicURL: "https://a.example.net:18448", Aliases: []string{"http://extra.example.net:8080"}, UpstreamURL: "http://sensitive.lan"},
		{ID: 2, PublicURL: "http://b.example.net"},
	}
	for _, tc := range []struct {
		preset                  string
		https, redirect, manual bool
	}{
		{"nginx-http", false, false, false},
		{"nginx-cert-dual", true, false, true},
		{"nginx-cert-301", true, true, true},
		{"caddy-http", false, false, false},
		{"caddy-auto-301", true, true, false},
		{"caddy-auto-dual", true, false, false},
		{"caddy-cert-301", true, true, true},
	} {
		t.Run(tc.preset, func(t *testing.T) {
			const backend = "[::1]:9000"
			cfg, err := renderNodeProxyConfig(tc.preset, backend, "/etc/tls/shared pair", sites)
			if err != nil {
				t.Fatal(err)
			}
			if tc.redirect && tc.manual && !strings.Contains(cfg, "/.well-known/acme-challenge/") {
				t.Fatal("HTTP-01 would be redirected before reaching the gateway")
			}
			for _, want := range []string{"a.example.net", "extra.example.net", "b.example.net", backend} {
				if !strings.Contains(cfg, want) {
					t.Errorf("missing %s", want)
				}
			}
			for _, forbidden := range []string{"sensitive.lan", ":18448", ":8080", "default_server"} {
				if strings.Contains(cfg, forbidden) {
					t.Errorf("unexpected %q", forbidden)
				}
			}
			for _, file := range []string{"fullchain.pem", "privkey.pem"} {
				n := strings.Count(cfg, `"/etc/tls/shared pair/`+file+`"`)
				if tc.manual && n != len(sites) || !tc.manual && n != 0 {
					t.Errorf("%s is written %d times", file, n)
				}
			}
			if strings.HasPrefix(tc.preset, "nginx-") {
				if strings.Contains(cfg, "listen 443 ssl;") != tc.https ||
					strings.Contains(cfg, "return 301 https://$1$request_uri;") != tc.redirect ||
					!strings.Contains(cfg, "proxy_set_header Host $http_host;") ||
					!strings.Contains(cfg, `if ($http_host !~* "^(a\.example\.net|extra\.example\.net)`) {
					t.Error("nginx listeners, redirects or host allowlist do not match")
				}
			} else {
				if strings.Contains(cfg, "https://a.example.net") != tc.https ||
					strings.Contains(cfg, "redir https://extra.example.net{uri} 301") != tc.redirect ||
					!strings.Contains(cfg, "http://a.example.net") {
					t.Error("Caddy HTTP or HTTPS handling does not match")
				}
			}
		})
	}
}

func TestProxyExportIPAndCustomCertificateFiles(t *testing.T) {
	sites := []store.Site{{PublicURL: "http://[2001:db8::1]:8080", Aliases: []string{"http://192.0.2.5"}}}
	for _, preset := range []string{"caddy-cert-301", "nginx-cert-301"} {
		cfg, err := renderNodeProxyConfig(preset, "node.lan:8080", "/etc/pub cert.crt\r\n/etc/my key.key", sites)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"[2001:db8::1]", "192.0.2.5", `"/etc/pub cert.crt"`, `"/etc/my key.key"`} {
			if !strings.Contains(cfg, want) {
				t.Errorf("%s: missing %s", preset, want)
			}
		}
	}
}

func TestProxyExportRejectsInvalidInput(t *testing.T) {
	sites := []store.Site{{PublicURL: "http://test.lan"}}
	for _, backend := range []string{"127.0.0.1", ":80", "bad:0", "bad:65536", "http://lan:81", "bad;host:1234", "lan:88/path", "lan:88\nfoo"} {
		if _, err := renderNodeProxyConfig("nginx-http", backend, "", sites); err == nil {
			t.Errorf("accepted backend %q", backend)
		}
	}
	for _, paths := range []string{"", "relative", "/a\n/b\n/c", "/foo$bar", "/foo{var}", "/a\nsame", "/a\n/a", `/a\dir`, `/a"b`} {
		if _, err := renderNodeProxyConfig("caddy-cert-301", "localhost:80", paths, sites); err == nil {
			t.Errorf("accepted certificate input %q", paths)
		}
	}
	if _, err := renderNodeProxyConfig("unknown", "localhost:80", "", sites); err == nil {
		t.Error("accepted unknown preset")
	}
	if _, err := renderNodeProxyConfig("nginx-http", "localhost:80", "", nil); err == nil {
		t.Error("accepted empty selection")
	}
	if _, err := renderNodeProxyConfig("nginx-http", "localhost:80", "", []store.Site{{PublicURL: "http://a.example.net", Aliases: []string{"http://bad;host"}}}); err == nil {
		t.Error("accepted an invalid alias")
	}
}
