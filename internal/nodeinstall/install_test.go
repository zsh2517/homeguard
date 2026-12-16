package nodeinstall

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
				"'/opt/homeguard' '0.0.0.0:18448'", "'https://id.example.net' 'false' 'homeguard' 'false'"},
		},
		{
			Options{Mode: "heredoc", Action: "service-only", Init: "openrc", InstallDir: "/opt/lan-gateway",
				Listen: "[::]:18448", ControlURL: "http://[::1]:18080", Token: token, ServiceUser: "root", AllowUpgrade: true},
			[]string{"'service-only' 'foreground' 'openrc'", "'/opt/lan-gateway' '[::]:18448'",
				"'http://[::1]:18080' 'true' 'root' 'false' <<'HOMEGUARD_INSTALL'", "main \"$@\"", "\nHOMEGUARD_INSTALL\n"},
		},
		{
			Options{ControlURL: "https://id.example.net", Token: token, AllowRestart: true},
			[]string{"'https://id.example.net' 'false' 'homeguard' 'true'"},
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

// Exercise only argument parsing and configuration generation. Running the
// installation entry point would download a program and modify a real service.
func TestNodeInstallConfigCompatibility(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux installer")
	}
	functions, _, ok := strings.Cut(Script, "\nmain \"$@\"")
	if !ok {
		t.Fatal("missing installer entry point")
	}
	script := functions + `
parse_options "$@"
trap cleanup EXIT
account_uid=$EUID
account_gid=$(id -g)
prepare_config
check_or_install "$config_tmp" "$config" 0400
`
	for _, tt := range []struct {
		name, upgrade, restart, config string
	}{
		{"legacy", "false", "", "allowUpgrade = false\n"},
		{"default", "false", "false", "allowUpgrade = false\nallowRestart = false\n"},
		{"upgrade-only", "true", "false", "allowUpgrade = true\nallowRestart = false\n"},
		{"restart-only", "false", "true", "allowUpgrade = false\nallowRestart = true\n"},
		{"both", "true", "true", "allowUpgrade = true\nallowRestart = true\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			directory := t.TempDir()
			config := filepath.Join(directory, "homeguard.toml")
			run := func(restart string) (string, error) {
				args := []string{"-c", script, "installer", "service", "foreground", "systemd", directory, "0.0.0.0:18448", "https://id.example.net", tt.upgrade, "homeguard"}
				if restart != "" {
					args = append(args, restart)
				}
				cmd := exec.Command("bash", args...)
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOMEGUARD_NODE_TOKEN=test-token"}
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			if out, err := run("invalid"); err == nil || !strings.Contains(out, "invalid restart setting") {
				t.Fatal("did not reject an invalid setting", err, out)
			}
			for range 2 {
				if out, err := run(tt.restart); err != nil {
					t.Fatal(err, out)
				}
			}
			want := "[app]\n" + tt.config + "\n[gateway]\nlisten = \"0.0.0.0:18448\"\ncontrol_url = \"https://id.example.net\"\ncontrol_token = \"test-token\"\n"
			change := "true"
			if tt.restart == "true" {
				change = "false"
			}
			if out, err := run(change); err == nil || !strings.Contains(out, "existing configuration differs") {
				t.Fatal("unexpected handling of an existing local configuration", err, out)
			}
			got, err := os.ReadFile(config)
			if err != nil || string(got) != want {
				t.Fatal("local configuration was not preserved", err)
			}
		})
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
