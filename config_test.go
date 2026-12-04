package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIndependentControlAndGatewayConfig(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "")
	t.Setenv("NODE_TEST_TOKEN", "configured-value")
	const control = "[control]\nlisten='127.0.0.1:18447'\npublic_url='https://control.example'\n"
	const gateway = "[gateway]\nlisten='127.0.0.1:18448'\ncontrol_url='127.0.0.1:18447'\ncontrol_token='${NODE_TEST_TOKEN}'\n"
	for _, tc := range []struct {
		name, config              string
		control, gateway, invalid bool
		upgrades                  bool
	}{
		{"control only", control, true, false, false, false},
		{"gateway only", gateway, false, true, false, false},
		{"both", control + gateway, true, true, false, false},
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
			if cfg.Gateway != nil && (cfg.Gateway.ControlToken != "configured-value" || cfg.Gateway.ControlURL != "http://127.0.0.1:18447") {
				t.Fatal("gateway token or listening address not resolved")
			}
			if cfg.Control != nil && cfg.Control.SelfToken != "" {
				t.Fatal("an omitted self token should remain disabled")
			}
		})
	}
}
