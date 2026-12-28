package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homelab-gateway/internal/console"
)

func TestExampleConfigs(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("HOMEGUARD_SELF_TOKEN", "example-self")
	t.Setenv("HOMEGUARD_NODE_TOKEN", "example-node")
	t.Setenv("HOMEGUARD_CERTIFICATE_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	for _, file := range []string{"homeguard-main.toml.example", "homeguard-node.toml.example"} {
		t.Run(file, func(t *testing.T) {
			t.Setenv("GATEWAY_CONFIG", file)
			cfg, err := loadConfig()
			if err != nil {
				t.Fatal(err)
			}
			g := cfg.Gateway
			if g == nil || g.Listen != ":80" || g.HTTPSListen != ":443" {
				t.Fatal("example gateway listeners missing")
			}
			if file == "homeguard-node.toml.example" {
				if cfg.Control != nil || g.ControlToken != "example-node" || !strings.HasPrefix(g.ControlURL, "https://") {
					t.Fatal("expected a standalone HTTPS gateway")
				}
				return
			}
			if enabled, _ := cfg.controlIngress(); !enabled || cfg.Control.CertificateAESKey == "" || cfg.Control.Listen == g.Listen {
				t.Fatal("expected a SELF gateway with TLS and a dedicated control port")
			}
			// Exercise the optional third-party login example as written.
			text, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(text), "\n")
			for i, line := range lines {
				if strings.TrimSpace(line) == "# [[external_oidc]]" && i+5 < len(lines) {
					for j := i; j <= i+5; j++ {
						lines[j] = strings.TrimPrefix(lines[j], "# ")
					}
					break
				}
			}
			path := filepath.Join(t.TempDir(), "oidc.toml")
			if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GATEWAY_CONFIG", path)
			if cfg, err = loadConfig(); err != nil || len(cfg.ExternalOIDC) != 1 {
				t.Fatalf("optional OIDC example: %v", err)
			}
			if _, err = console.NewExternalLogin(cfg.Control.PublicURL, cfg.ExternalOIDC); err != nil {
				t.Fatal(err)
			}
		})
	}
}
