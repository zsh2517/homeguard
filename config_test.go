package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIndependentControlAndGatewayConfig(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("NODE_TEST_TOKEN", "configured-value")
	t.Setenv("CERT_TEST_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	const control = "[control]\nlisten='127.0.0.1:18447'\npublic_url='https://control.example'\n"
	const gateway = "[gateway]\nlisten='127.0.0.1:18448'\ncontrol_url='127.0.0.1:18447'\ncontrol_token='${NODE_TEST_TOKEN}'\n"
	for _, tc := range []struct {
		name, config              string
		control, gateway, invalid bool
		upgrades                  bool
	}{
		{"control only", control, true, false, false, false},
		{"certificate key", control + "certificate_aes_key='${CERT_TEST_KEY}'\nacme_staging=true\n", true, false, false, false},
		{"invalid certificate key", control + "certificate_aes_key='invalid'\n", true, false, true, false},
		{"gateway HTTPS", gateway + "https_listen=':443'\n", false, true, false, false},
		{"insecure TLS delivery", "[gateway]\nlisten=':80'\nhttps_listen=':443'\ncontrol_url='http://remote.test'\ncontrol_token='test'\n", false, true, true, false},
		{"overlapping listeners", gateway + "https_listen='127.0.0.1:18448'\n", false, true, true, false},
		{"gateway only", gateway, false, true, false, false},
		{"both", control + gateway, true, true, false, false},
		{"disabled gateway on control", control + "[gateway]\nenabled=false\n", true, false, false, false},
		{"disabled standalone", "[gateway]\nenabled=false\ncontrol_token='${EMPTY_NODE_TOKEN}'\n", false, false, false, false},
		{"explicitly enabled", gateway + "enabled=true\n", false, true, false, false},
		{"empty app table", "[app]\n" + gateway, false, true, false, false},
		{"allow upgrade", "[app]\nallowUpgrade=true\n" + gateway, false, true, false, true},
		{"neither", "", false, false, true, false},
		{"incomplete gateway", control + "[gateway]\nlisten=':8080'\n", false, false, true, false},
		{"missing token", "[gateway]\nlisten=':8080'\ncontrol_url='https://idp.example'\n", false, false, true, false},
		{"old mode", control + "mode='server'\n", false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "homeguard.toml")
			if err := os.WriteFile(path, []byte(tc.config), 0400); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GATEWAY_CONFIG", path)
			cfg, err := loadConfig()
			if (err != nil) != tc.invalid {
				t.Fatalf("unexpected config result: %v", err)
			}
			if tc.invalid {
				return
			}
			if (cfg.Control != nil) != tc.control || (cfg.Gateway != nil) != tc.gateway {
				t.Fatal("wrong active components")
			}
			if cfg.App.AllowUpgrade != tc.upgrades {
				t.Fatal("unexpected app.allowUpgrade")
			}
			if !cfg.App.AllowRestart {
				t.Fatal("existing config must preserve its remote restart setting")
			}
			if cfg.Gateway != nil && (cfg.Gateway.ControlToken != "configured-value" || cfg.Gateway.ControlURL != "http://127.0.0.1:18447") {
				t.Fatal("gateway token or listening address not resolved")
			}
			if cfg.Control != nil && cfg.Control.SelfToken != "" {
				t.Fatal("an omitted self token should remain disabled")
			}
		})
	}
}

func TestLocalNodeOptOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "homeguard.toml")
	t.Setenv("GATEWAY_CONFIG", path)
	if err := os.WriteFile(path, []byte("[app]\nallowUpgrade=true\nallowRestart=false\n[gateway]\nenabled=false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig()
	if err != nil || cfg.App.AllowRestart || !cfg.App.AllowUpgrade || cfg.Gateway != nil {
		t.Fatalf("local opt-out ignored: %v", err)
	}
	if err := run([]string{"serve"}); err != nil {
		t.Fatal(err)
	}
}
