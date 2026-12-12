package integration

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func startManagedTestProcess(t *testing.T, executable, config string) <-chan error {
	t.Helper()
	var logs bytes.Buffer
	cmd := exec.Command(executable, "serve")
	cmd.Env = append(os.Environ(), "GATEWAY_CONFIG="+config, "LISTEN_ADDR=")
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		exited <- cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = cmd.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Log(logs.String())
		}
	})
	return exited
}

func requireRestart(t *testing.T, exited <-chan error) {
	t.Helper()
	select {
	case err := <-exited:
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != 75 {
			t.Fatalf("expected restart exit 75, got %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("process did not exit for restart")
	}
}

func TestNodeUpgradeAndManagedRestart(t *testing.T) {
	current, previous := os.Getenv("GATEWAY_TEST_BINARY"), os.Getenv("GATEWAY_TEST_UPGRADE_BINARY")
	if runtime.GOOS != "linux" || current == "" || previous == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires Linux binaries and isolated PostgreSQL")
	}
	app, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	oldApp, err := os.ReadFile(previous)
	if err != nil {
		t.Fatal(err)
	}
	version, err := exec.Command(current, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	put := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	controlDir := t.TempDir()
	controlBin, controlCfg := filepath.Join(controlDir, "homeguard"), filepath.Join(controlDir, "homeguard.toml")
	put(controlBin, app)
	controlPort := availablePort(t)
	controlRPC := fmt.Sprintf("http://127.0.0.1:%d", controlPort)
	controlURL := controlRPC
	put(controlCfg, fmt.Appendf(nil, "[control]\nlisten='127.0.0.1:%d'\npublic_url=%q\n", controlPort, controlURL))
	controlExit := startManagedTestProcess(t, controlBin, controlCfg)
	admin := browser(t)
	waitNodeStatus(t, admin, controlURL+"/healthz", 200)
	request(t, admin, "POST", controlURL+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	nodes := request(t, admin, "GET", controlURL+"/nodes", nil, 200)
	if !strings.Contains(string(nodes.body), strings.TrimSpace(string(version))) {
		t.Fatal("controller version is missing from the node page")
	}
	csrf := formValue(t, nodes, "csrf_token")
	commands := *admin
	commands.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	trigger := func(path string, status int, extra ...string) {
		t.Helper()
		form := url.Values{"csrf_token": {csrf}}
		if len(extra) > 0 {
			form.Set("checksum", extra[0])
		}
		request(t, &commands, "POST", controlURL+path, form, status)
	}

	workerName := fmt.Sprintf("upgrade-fixture-%d", time.Now().UnixNano())
	created := request(t, admin, "POST", controlURL+"/nodes", url.Values{"csrf_token": {csrf}, "name": {workerName}}, 201)
	token := regexp.MustCompile(`id="node-token"[^>]*value="([^"]+)"`).FindSubmatch(created.body)
	if len(token) != 2 {
		t.Fatal("no gateway credential in node creation response")
	}
	installer := request(t, admin, "GET", controlURL+"/node-install/script.sh", nil, http.StatusOK)
	if !bytes.HasPrefix(installer.body, []byte("#!")) {
		t.Fatal("public installer script is missing the script interpreter")
	}
	download, err := http.NewRequest(http.MethodGet, controlURL+"/node-install/binary", nil)
	if err != nil {
		t.Fatal(err)
	}
	download.Header.Set("Authorization", "Bearer "+string(token[1]))
	download.Header.Set("X-HomeGuard-Platform", "linux/"+runtime.GOARCH)
	resp, err := admin.Do(download)
	if err != nil {
		t.Fatal(err)
	}
	gotBinary, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(app))+1))
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || !bytes.Equal(gotBinary, app) ||
		resp.Header.Get("X-HomeGuard-SHA256") != fmt.Sprintf("%x", sha256.Sum256(app)) {
		t.Fatalf("installer did not receive the running controller binary: %d %v", resp.StatusCode, err)
	}
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var nodeID int64
	if err := db.QueryRow("SELECT id FROM gateway_nodes WHERE name=$1", workerName).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	node := fmt.Sprintf("/nodes/%d", nodeID)
	installPage := request(t, admin, "GET", controlURL+node+"/install", nil, 200)
	form := url.Values{
		"mode": {"curl"}, "action": {"service"}, "init": {"systemd"}, "runner": {"foreground"},
		"listen": {"0.0.0.0:18448"}, "install_dir": {"/opt/homeguard"}, "account": {"root"},
	}
	installCommand := submitForm(t, admin, installPage, controlURL+node+"/install", form)
	if !strings.Contains(string(installCommand.body), controlURL+"/node-install/script.sh") ||
		!bytes.Contains(installCommand.body, token[1]) {
		t.Fatal("installer form did not generate a script for the selected node")
	}
	workerDir := t.TempDir()
	workerBin, workerCfg := filepath.Join(workerDir, "homeguard"), filepath.Join(workerDir, "homeguard.toml")
	put(workerBin, oldApp)
	workerPort := availablePort(t)
	workerURL := fmt.Sprintf("http://unassigned.test:%d/", workerPort)
	for _, allow := range []bool{false, true} {
		put(workerCfg, fmt.Appendf(nil, "[app]\nallowUpgrade=%t\n[gateway]\nlisten='127.0.0.1:%d'\ncontrol_url=%q\ncontrol_token=%q\n",
			allow, workerPort, controlRPC, string(token[1])))
		workerExit := startManagedTestProcess(t, workerBin, workerCfg)
		waitNodeStatus(t, admin, workerURL, 404)
		if allow {
			form := url.Values{"csrf_token": {csrf}, "target_version": {"0.0.1"}}
			request(t, &commands, "POST", controlURL+node+"/upgrade", form, http.StatusConflict)
			form.Set("target_version", strings.TrimSpace(string(version)))
			request(t, &commands, "POST", controlURL+node+"/upgrade", form, http.StatusSeeOther)
		} else {
			trigger(node+"/upgrade", 409)
			trigger(node+"/restart", 303)
		}
		requireRestart(t, workerExit)
	}
	replaced, err := os.ReadFile(workerBin)
	if err != nil || !bytes.Equal(replaced, app) {
		t.Fatalf("node did not install the controller image: %v", err)
	}
	backup, err := os.ReadFile(workerBin + ".previous")
	if err != nil || !bytes.Equal(backup, oldApp) {
		t.Fatalf("node did not retain the previous image: %v", err)
	}
	startManagedTestProcess(t, workerBin, workerCfg)
	waitNodeStatus(t, admin, workerURL, 404)
	trigger(node+"/upgrade", 409)

	staged := filepath.Join(controlDir, "homeguard.next")
	put(staged, oldApp)
	checksum := fmt.Sprintf("%x", sha256.Sum256(oldApp))
	shown := request(t, admin, "GET", controlURL+"/nodes", nil, 200)
	if !strings.Contains(string(shown.body), checksum) {
		t.Fatal("controller's staged checksum is missing")
	}
	trigger("/nodes/restart", 202)
	requireRestart(t, controlExit)
	if _, err := os.Stat(staged); err != nil {
		t.Fatalf("normal restart consumed stage: %v", err)
	}
	controlExit = startManagedTestProcess(t, controlBin, controlCfg)
	waitNodeStatus(t, admin, controlURL+"/healthz", 200)
	trigger("/nodes/upgrade", 409, strings.Repeat("0", 64))
	trigger("/nodes/upgrade", 202, checksum)
	requireRestart(t, controlExit)
	startManagedTestProcess(t, controlBin, controlCfg)
	waitNodeStatus(t, admin, controlURL+"/healthz", 200)
	version, err = exec.Command(controlBin, "version").Output()
	if err != nil || strings.TrimSpace(string(version)) != "0.1.99" {
		t.Fatalf("staged update did not take effect: %q %v", version, err)
	}
	submitForm(t, admin, nodes, controlURL+node+"/delete", url.Values{})
}
