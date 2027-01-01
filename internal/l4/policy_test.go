package l4

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPolicyBoundaries(t *testing.T) {
	p := Policy{HTTP: ":80", HTTPS: ":443", Control: "127.0.0.1:18447", AllowedPorts: "80,443, 8080,8081,8800-8899,8880-8890,18447"}
	ports, err := p.Ports()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{8080, 8081, 8800, 8881, 8899} {
		if !ports[n] {
			t.Fatal(n)
		}
	}
	for _, n := range []int{0, 80, 443, 8799, 8900, 18447} {
		if ports[n] {
			t.Fatal(n)
		}
	}
	for _, s := range []string{"0", "65536", "1-0", "80,,443", "90-80", "-2", "88-90-91", "8080,", "a", "1-65536"} {
		if _, err := ParsePorts(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if cfg := p.Defaults(); len(cfg.Listeners) != 2 || len(cfg.Listeners[0].TLS) != 0 || p.Extended("http") || p.Extended("https") {
		t.Fatal("unexpected default")
	}
	if c := (Policy{HTTP: ":80"}).Defaults(); len(c.Listeners) != 1 {
		t.Fatal("invented listener")
	}
	for _, scheme := range []string{"http", "https"} {
		p.MoreHTTP = scheme == "http"
		p.MoreHTTPS = scheme == "https"
		for i, l := range p.Defaults().Listeners {
			c := p.Defaults()
			c.Listeners[i].Unknown = &Target{Address: "[::1]:10002"}
			_, err := p.Validate(c, nil)
			if (err == nil) != (l.Kind == scheme) {
				t.Fatalf("switch %s, kind %s: %v", scheme, l.Kind, err)
			}
		}
	}
}

func TestPolicyOrderAndRevocation(t *testing.T) {
	p := Policy{HTTP: ":80", HTTPS: ":443", Secure: true, MoreHTTPS: true, AllowedPorts: "8080-8082"}
	fs, err := FeatureMap([]Feature{{ID: "hi", Name: "HI", Kind: "hex", Value: "01AF"}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.Defaults()
	target := &Target{Address: "127.0.0.1:2900", TLS: true, ClientCert: "31", Trust: "43"}
	branch := Rule{Name: "A", Action: "terminate", Certificate: "8", SNI: "*.demo.test", ALPN: []string{"mqtt"}, Negotiate: []string{"mqtt"}, Inner: []Rule{{Feature: "hi", Action: "forward", Target: target}}}
	cfg.Listeners[1].TLS = append([]Rule{branch}, cfg.Listeners[1].TLS...)
	cfg.Listeners = append(cfg.Listeners, Listener{Address: "[::1]:8082", Kind: "extra", Direct: &Target{Address: "[::1]:1234"}})
	data, _ := json.Marshal(cfg)
	for i := 0; i < 3; i++ {
		var next Config
		if err := json.Unmarshal(data, &next); err != nil {
			t.Fatal(err)
		}
		next, issue := p.Reconcile(next)
		refs, err := p.Validate(next, fs)
		if issue != "" || err != nil || len(refs.Certificates) != 3 || !refs.Features["hi"] || !refs.WebTLS || next.Listeners[1].TLS[0].Name != "A" {
			t.Fatalf("%#v %q %v", refs, issue, err)
		}
		data, _ = json.Marshal(next)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Listeners = c.Listeners[1:] },
		func(c *Config) { c.Listeners[1].TLS[1].Disabled = true },
		func(c *Config) { c.Listeners[2].Address = ":8083" },
		func(c *Config) { c.Listeners[1].TLS[0].Inner[0].Action = "terminate" },
		func(c *Config) { c.Listeners[1].TLS[0].Inner[0].Feature = "missing" },
		func(c *Config) {
			r := &c.Listeners[1].TLS[0].Inner[0]
			r.Disabled = true
			r.Target.ClientCert = c.Listeners[1].TLS[0].Certificate
		},
		func(c *Config) { c.Listeners[1].TLS[0].ALPN = []string{"-", "mqtt"} },
		func(c *Config) { c.Listeners[1].TLS[0].SNI = "ip.*.test" },
		func(c *Config) { c.Listeners[1].TLS[0].ALPN = []string{strings.Repeat("a", 256)} },
		func(c *Config) { c.Listeners[1].TLSFallback = target },
		func(c *Config) { c.Listeners[2].Proxy = "v1" },
		func(c *Config) { c.Listeners[2].Direct = &Target{Address: ":65536"} },
	} {
		var next Config
		_ = json.Unmarshal(data, &next)
		change(&next)
		if _, err = p.Validate(next, fs); err == nil {
			t.Fatalf("invalid config accepted: %+v", next)
		}
	}
	p.MoreHTTPS = false
	if _, issue := p.Reconcile(cfg); issue == "" {
		t.Fatal("disabling only a primary extension must report paused rules")
	}
	if _, issue := p.Reconcile(p.Defaults()); issue != "" {
		t.Fatalf("default listener paused: %s", issue)
	}
	p.AllowedPorts = ""
	if _, err := p.Validate(cfg, fs); err == nil {
		t.Fatal("accepted stale authority")
	}
	reduced, issue := p.Reconcile(cfg)
	refs, err := p.Validate(reduced, fs)
	if err != nil || len(refs.Certificates) > 0 || len(reduced.Listeners) != 2 || issue == "" {
		t.Fatalf("revoked: %v %#v", err, reduced)
	}
}

func TestWebTLSNeedsSecureDelivery(t *testing.T) {
	p := Policy{HTTP: ":80", MoreHTTP: true}
	c := p.Defaults()
	c.Listeners[0].TLS = []Rule{{Action: "homeguard-https"}}
	if _, err := p.Validate(c, nil); err == nil {
		t.Fatal("allowed a website TLS handler without certificate transport")
	}
	p.Secure = true
	if refs, err := p.Validate(c, nil); err != nil || !refs.WebTLS {
		t.Fatalf("authorized listener without separate HTTPS port: %v", err)
	}
}
