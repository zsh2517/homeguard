package nodeinstall

import (
	"strings"
	"testing"
)

func TestGenerateInstallationCommands(t *testing.T) {
	const token = "hg_node_install_test"
	for _, tc := range []struct {
		options Options
		expect  []string
	}{
		{
			Options{ControlURL: "https://id.example.net/", Token: token, Sudo: true},
			[]string{"--proto '=https'", "'https://id.example.net/node-install/script.sh' |",
				"sudo --preserve-env=HOMEGUARD_NODE_TOKEN bash -s", "'service' 'foreground' 'systemd'",
				"'/opt/homeguard' '0.0.0.0:18448'", "'https://id.example.net' 'false' 'homeguard'"},
		},
		{
			Options{Mode: "heredoc", Action: "service-only", Init: "openrc", InstallDir: "/opt/lan-gateway",
				Listen: "[::]:18448", ControlURL: "http://[::1]:18080", Token: token, ServiceUser: "root", AllowUpgrade: true},
			[]string{"'service-only' 'foreground' 'openrc'", "'/opt/lan-gateway' '[::]:18448'",
				"'http://[::1]:18080' 'true' 'root' <<'HOMEGUARD_INSTALL'", "main \"$@\"", "\nHOMEGUARD_INSTALL\n"},
		},
	} {
		code, err := Generate(tc.options)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range tc.expect {
			if !strings.Contains(code, value) {
				t.Errorf("generated installer is missing %q", value)
			}
		}
		if strings.Count(code, token) != 1 {
			t.Error("token must appear only in the initial environment assignment")
		}
	}
}

func TestRejectInvalidOrUnsafeInstallationOptions(t *testing.T) {
	for _, option := range []Options{
		{ControlURL: "http://gateway.example.net"},
		{ControlURL: "https://gateway.example.net/another/path"},
		{ControlURL: "https://person@gateway.example.net/"},
		{ControlURL: "https://gateway.example.net/?token=x"},
		{ControlURL: "https://[::1]:70000"},
		{InstallDir: "/usr/local/bin"},
		{InstallDir: "/etc/systemd/system"},
		{InstallDir: "/opt/\"; echo 'unexpected'"},
		{Listen: "0.0.0.0:0"},
		{ServiceUser: "x:y"},
		{Token: "bad-token\r\nX-Extra: ignored"},
	} {
		if option.ControlURL == "" {
			option.ControlURL = "https://id.example.net"
		}
		if option.Token == "" {
			option.Token = "test-token"
		}
		if _, err := Generate(option); err == nil {
			t.Errorf("accepted unsafe options: %+v", option)
		}
	}
}
