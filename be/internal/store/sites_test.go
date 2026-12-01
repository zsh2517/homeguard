package store

import "testing"

func TestNormalizeUpstreamHostMode(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", "upstream"}, {"upstream", "upstream"}, {"request", "request"}, {"unknown", ""},
	} {
		site := Site{Name: "NAS", PublicURL: "http://nas.home", UpstreamURL: "http://localhost:5000", UpstreamHostMode: tc.input}
		err := site.Normalize("control.home")
		if tc.want == "" {
			if err == nil {
				t.Errorf("accepted unknown Host mode %q", tc.input)
			}
		} else if err != nil || site.UpstreamHostMode != tc.want {
			t.Errorf("mode %q: got %q, %v; want %q", tc.input, site.UpstreamHostMode, err, tc.want)
		}
	}
}

func TestCustomUpstreamHost(t *testing.T) {
	base := Site{Name: "NAS", PublicURL: "http://nas.home", UpstreamURL: "https://127.0.0.1", UpstreamHostMode: "custom"}
	for _, host := range []string{"app", "nas.Home:8080", "192.168.1.1", "[::1]:8443", "[2001:db8::2]"} {
		site := base
		site.UpstreamHost = host
		if err := site.Normalize("control.home"); err != nil || site.UpstreamHost != host {
			t.Errorf("valid Host %q: %v", host, err)
		}
	}
	for _, host := range []string{"", "with space", "user@foo", "http://app.home", "foo/bar", "foo?", "foo#", "foo:0", "foo:65536", "foo:", "[foo]", "::1", "foo\r\nother: value"} {
		site := base
		site.UpstreamHost = host
		if site.Normalize("control.home") == nil {
			t.Errorf("accepted invalid Host %q", host)
		}
	}
	for _, mode := range []string{"", "upstream", "request"} {
		site := base
		site.UpstreamHostMode = mode
		site.UpstreamHost = "stale.home"
		if err := site.Normalize("control.home"); err != nil || site.UpstreamHost != "" {
			t.Errorf("mode %q retained custom Host: %+v, %v", mode, site, err)
		}
	}
}

func TestNormalizeSite(t *testing.T) {
	base := Site{Name: "NAS", PublicURL: "http://NAS.Home.:8080/", UpstreamURL: "https://192.168.1.1/files", InsecureSkipVerify: true}
	site := base
	if err := site.Normalize("gateway.home"); err != nil || site.Domain != "nas.home" || site.PublicURL != "http://nas.home:8080" || site.Policy != "allowlist" {
		t.Fatalf("normalization: %+v, %v", site, err)
	}
	for _, bad := range []string{"https://nas.home", "http://nas.home/files", "http://gateway.home.:8080", "http://user@nas.home", "http://nas.home:99999", "http://invalid..domain", "http://nas.home?x"} {
		t.Run(bad, func(t *testing.T) {
			v := base
			v.PublicURL = bad
			if v.Normalize("gateway.home") == nil {
				t.Fatal("accepted invalid public URL")
			}
		})
	}
	for _, bad := range []string{"file:///etc/hosts", "https://user:pw@nas.home", "http://nas.home", "https://nas.home/file?q=1"} {
		t.Run(bad, func(t *testing.T) {
			v := base
			v.UpstreamURL = bad
			if v.Normalize("gateway.home") == nil {
				t.Fatal("accepted invalid upstream/TLS combination")
			}
		})
	}
}
