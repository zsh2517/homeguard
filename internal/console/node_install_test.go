package console

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"homelab-gateway/internal/store"
)

func TestNodeInstallPageDefaultsAndProtectedOutput(t *testing.T) {
	const origin = "https://home.test"
	req := httptest.NewRequest(http.MethodGet, origin+"/nodes/9/install", nil)
	opts, account, custom, err := nodeInstallOptions(req, origin)
	if err != nil || opts.Mode != "curl" || opts.Action != "service" || opts.Init != "systemd" || account != "homeguard" || opts.AllowUpgrade || opts.AllowRestart || !opts.Sudo {
		t.Fatalf("unexpected defaults: %+v, %q, %v", opts, account, err)
	}
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	const command = "bash <<'END'\n</textarea><script>fixture</script>\nEND\n"
	err = renderer.Render(out, http.StatusOK, "node-install.html", map[string]any{
		"node": store.GatewayNode{ID: 9, Name: "Branch"}, "options": opts, "account": account, "custom_user": custom, "script": command,
	})
	if err != nil {
		t.Fatal(err)
	}
	result := out.Body.String()
	for _, name := range []string{"allow_upgrade", "allow_restart"} {
		_, after, ok := strings.Cut(result, `name="`+name+`"`)
		tag, _, _ := strings.Cut(after, ">")
		if !ok || strings.Contains(tag, "checked") {
			t.Errorf("missing or preselected remote operation %s", name)
		}
	}
	if !strings.Contains(result, `action="/nodes/9/install"`) || !strings.Contains(result, `value="curl" selected`) ||
		strings.Contains(result, "</textarea><script>fixture</script>") || !strings.Contains(result, "&lt;script&gt;fixture&lt;/script&gt;") ||
		out.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("installation output was not rendered as confidential text")
	}
}

func TestNodeInstallCapabilitiesIndependent(t *testing.T) {
	const origin = "https://home.test"
	for _, name := range []string{"allow_upgrade", "allow_restart"} {
		req := httptest.NewRequest(http.MethodPost, origin+"/nodes/9/install", nil)
		req.PostForm = url.Values{"action": {"service"}, name: {"on"}}
		opts, _, _, err := nodeInstallOptions(req, origin)
		if err != nil || opts.AllowUpgrade != (name == "allow_upgrade") || opts.AllowRestart != (name == "allow_restart") {
			t.Fatalf("unexpected install options for %q: %+v (%v)", name, opts, err)
		}
	}
}

func TestNodeInstallDownloadWithoutRuntimeFields(t *testing.T) {
	const origin = "https://home.test"
	req := httptest.NewRequest(http.MethodPost, origin+"/nodes/9/install", nil)
	req.PostForm = url.Values{"action": {"download"}, "mode": {"curl"}, "install_dir": {"/opt/homeguard"}}
	opts, account, _, err := nodeInstallOptions(req, origin)
	if err != nil || opts.Action != "download" || account != "homeguard" || opts.AllowUpgrade {
		t.Fatalf("download-only selection should not require runtime fields: %+v %s %v", opts, account, err)
	}
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	err = renderer.Render(out, 200, "node-install.html", map[string]any{
		"node": store.GatewayNode{ID: 9}, "options": opts, "account": account,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := out.Body.String()
	if !strings.Contains(body, `src="/assets/node-install.js"`) || strings.Contains(body, `id="node-install-command"`) {
		t.Fatal("conditional fields must work before a command is generated")
	}
}

func TestNewNodeOffersCopyableInstallCommand(t *testing.T) {
	const origin = "https://home.test"
	const token = "fixture-token"
	command, err := defaultNodeInstallCommand(origin, token)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"/node-install/script.sh", "sudo", "'service'", "'systemd'", "'false' 'homeguard' 'false'"} {
		if !strings.Contains(command, expected) {
			t.Errorf("command missing %q", expected)
		}
	}
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	err = renderer.Render(out, http.StatusCreated, "nodes.html", map[string]any{
		"created_id": 9, "created_name": "Branch", "control_url": origin,
		"token": token, "created_script": command,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := out.Body.String()
	if !strings.Contains(body, `id="node-install-command"`) || !strings.Contains(body, `id="copy-install-command"`) ||
		!strings.Contains(body, `href="/nodes/9/install"`) || !strings.Contains(body, `src="/assets/node-install.js"`) {
		t.Fatal("new node page is missing install command or configuration link")
	}
}
