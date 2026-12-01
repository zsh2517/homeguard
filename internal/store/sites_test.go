package store

import "testing"

func TestSiteAccessLogMode(t *testing.T) {
	for _, tc := range []struct{ value, previous, want string }{
		{"", "off", "off"},           // Create through an older client.
		{"", "detailed", "detailed"}, // Update through an older client.
		{"brief", "detailed", "brief"}, {"off", "brief", "off"}, {"detailed", "off", "detailed"},
	} {
		mode, err := resolveAccessLogMode(tc.value, tc.previous)
		if err != nil || mode != tc.want {
			t.Errorf("mode %q with previous %q: got %q, %v", tc.value, tc.previous, mode, err)
		}
	}
	s := Site{Name: "NAS", PublicURL: "http://nas.home", UpstreamURL: "http://127.0.0.1", AccessLogMode: "verbose"}
	if err := s.Normalize("control.home"); err == nil {
		t.Fatal("accepted unsupported access logging mode")
	}
}

func TestSiteAliases(t *testing.T) {
	base := Site{Name: "test", PublicURL: "https://Main.Home.:8443/", UpstreamURL: "http://backend", Aliases: []string{"http://Guest.Home.:8001/", "https://[::1]:8088"}}
	if err := base.Normalize("control.home"); err != nil {
		t.Fatal(err)
	}
	if base.PublicURL != "https://main.home:8443" || base.Aliases[0] != "http://guest.home:8001" || base.Aliases[1] != "https://[::1]:8088" {
		t.Fatalf("bad canonical origins: %q %q", base.PublicURL, base.Aliases)
	}
	for _, bad := range []string{"http://MAIN.home:9999", "https://control.home.:1234", "ftp://other.home", "https://other.home/path", "http://other.home?x=1"} {
		v := base
		v.Aliases = []string{bad}
		if v.Normalize("control.home") == nil {
			t.Errorf("accepted alias %q", bad)
		}
	}
}

func TestNormalizeUpstreamHostMode(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", "upstream"}, {"upstream", "upstream"}, {"upstream_no_port", "upstream_no_port"},
		{"request", "request"}, {"request_no_port", "request_no_port"}, {"unknown", ""},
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
	for _, mode := range []string{"", "upstream", "upstream_no_port", "request", "request_no_port"} {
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
	for _, bad := range []string{"ftp://nas.home", "http://nas.home/files", "http://gateway.home.:8080", "https://user@nas.home", "http://nas.home:99999", "http://invalid..domain", "http://nas.home?x"} {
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
