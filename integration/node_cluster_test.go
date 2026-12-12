package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Use the previous release for the gateway when exercising a rolling upgrade.
// Only the control plane gets database credentials.
func runNodeTestProcess(t *testing.T, exe, config string, gatewayOnly bool) func() {
	t.Helper()
	if previous := os.Getenv("GATEWAY_TEST_LEGACY_GATEWAY"); gatewayOnly && previous != "" {
		exe = previous
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "homeguard.toml")
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, exe, "serve")
	cmd.Env = append(os.Environ(), "GATEWAY_CONFIG="+path, "LISTEN_ADDR=")
	if gatewayOnly {
		cmd.Env = append(cmd.Env, "DATABASE_URL=", "MIGRATION_DATABASE_URL=")
	}
	log, err := os.Create(filepath.Join(dir, "service.log"))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err = cmd.Start(); err != nil {
		cancel()
		log.Close()
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() { cancel(); _ = cmd.Wait(); _ = log.Close() })
	t.Cleanup(stop)
	return stop
}

func waitNodeStatus(t *testing.T, client *http.Client, target string, status int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var last int
	for time.Now().Before(deadline) {
		resp, err := client.Get(target)
		if err == nil {
			last = resp.StatusCode
			resp.Body.Close()
			if last == status {
				return
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("waiting for %s: got HTTP %d, want %d", target, last, status)
}

func startNodeTestControl(t *testing.T, exe, selfToken string) string {
	t.Helper()
	port := availablePort(t)
	origin := fmt.Sprintf("http://localhost:%d", port)
	startTestControllerAt(t, exe, selfToken, port)
	return origin
}

func startTestControllerAt(t *testing.T, exe, token string, port int) func() {
	t.Helper()
	stop := runNodeTestProcess(t, exe, fmt.Sprintf("[control]\nlisten='127.0.0.1:%d'\npublic_url='http://localhost:%d'\nself_token=%q\n", port, port, token), false)
	waitNodeStatus(t, browser(t), fmt.Sprintf("http://localhost:%d/healthz", port), 200)
	return stop
}

func runTestGateway(t *testing.T, exe, control, token string) int {
	t.Helper()
	port := availablePort(t)
	runNodeTestProcess(t, exe, fmt.Sprintf("[gateway]\nlisten='127.0.0.1:%d'\ncontrol_url=%q\ncontrol_token=%q\n", port, control, token), true)
	return port
}

func startNodeTestGateway(t *testing.T, exe, control, token string) int {
	t.Helper()
	port := runTestGateway(t, exe, control, token)
	waitNodeStatus(t, browser(t), fmt.Sprintf("http://unassigned.test:%d/", port), 404)
	return port
}

func TestSeparateNodeRoles(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires an isolated migrated PostgreSQL database")
	}
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	port := availablePort(t)
	control := fmt.Sprintf("http://localhost:%d", port)
	selfToken := "first-" + tag
	stop := startTestControllerAt(t, exe, selfToken, port)
	admin, visitor := browser(t), browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	page := request(t, admin, "GET", control+"/nodes", nil, 200)
	csrf := formValue(t, page, "csrf_token")
	selfName := "renamed-" + tag
	page = submitForm(t, admin, page, control+"/nodes/1/rename", url.Values{"name": {selfName}})
	if !strings.Contains(string(page.body), selfName) || strings.Contains(string(page.body), selfToken) {
		t.Fatal("reserved node rename or token confidentiality failed")
	}
	for _, op := range []string{"token", "rotate", "delete"} {
		path := "/nodes/1/" + op
		if strings.Contains(string(page.body), path) {
			t.Fatalf("reserved node page offers %s after rename", op)
		}
		result := request(t, admin, "POST", control+path, url.Values{"csrf_token": {csrf}}, 400)
		if strings.Contains(string(result.body), selfToken) {
			t.Fatalf("reserved node %s response contains the configured credential", op)
		}
	}
	// Changing the file token restarts only the controller. The stored name,
	// the existing administrator session and all node assignments are retained.
	stop()
	replacement := "second-" + tag
	startTestControllerAt(t, exe, replacement, port)
	page = request(t, admin, "GET", control+"/nodes", nil, 200)
	if !strings.Contains(string(page.body), selfName) || strings.Contains(string(page.body), replacement) {
		t.Fatal("startup overwrote reserved node name or exposed token")
	}
	oldPort := runTestGateway(t, exe, control, selfToken)
	waitNodeStatus(t, visitor, fmt.Sprintf("http://unknown.test:%d/", oldPort), 503)
	selfPort := startNodeTestGateway(t, exe, control, replacement)
	dupPort := runTestGateway(t, exe, control, replacement)
	waitNodeStatus(t, visitor, fmt.Sprintf("http://unknown.test:%d/", dupPort), 503)
	creation := request(t, admin, "POST", control+"/nodes", url.Values{"csrf_token": {csrf}, "name": {"worker-" + tag}}, 201)
	match := regexp.MustCompile(`id="node-token"[^>]*value="([^"]+)"`).FindSubmatch(creation.body)
	if match == nil {
		t.Fatal("node creation did not yield a credential")
	}
	workerPort := startNodeTestGateway(t, exe, control, string(match[1]))
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var workerID int64
	if err := db.QueryRow("SELECT id FROM gateway_nodes WHERE name=$1 AND deleted_at IS NULL", "worker-"+tag).Scan(&workerID); err != nil || workerID <= 1 {
		t.Fatalf("wrong worker ID: %v", err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "assigned upstream") }))
	defer up.Close()
	host := "private-" + tag + ".test"
	endpoint := func(port int) string { return fmt.Sprintf("http://%s:%d", host, port) }
	payload := map[string]any{"name": tag, "public_url": endpoint(workerPort), "upstream_url": up.URL, "policy": "public", "enabled": true, "node_ids": []int64{workerID}}
	var siteRow site
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", payload, 201).body, &siteRow); err != nil || siteRow.ID == 0 {
		t.Fatal("cannot create assigned site")
	}
	siteAPI := control + "/api/sites/" + strconv.FormatInt(siteRow.ID, 10)
	t.Cleanup(func() { request(t, admin, "DELETE", siteAPI, nil, 204) })
	if got := request(t, visitor, "GET", endpoint(workerPort)+"/", nil, 200); string(got.body) != "assigned upstream" {
		t.Fatal("worker failed to reach upstream")
	}
	request(t, visitor, "GET", endpoint(selfPort)+"/", nil, 404)
	request(t, visitor, "GET", endpoint(selfPort)+"/_gateway/login", nil, 404)
	payload["node_ids"] = []int64{1}
	request(t, admin, "PUT", siteAPI, payload, 200)
	request(t, visitor, "GET", endpoint(workerPort)+"/", nil, 404)
	request(t, visitor, "GET", endpoint(selfPort)+"/", nil, 200)
	request(t, visitor, "GET", endpoint(dupPort)+"/", nil, 503)
	page = submitForm(t, admin, page, fmt.Sprintf("%s/nodes/%d/delete", control, workerID), url.Values{})
	if strings.Contains(string(page.body), "worker-"+tag) {
		t.Fatal("deleted node still listed")
	}
	waitNodeStatus(t, visitor, endpoint(workerPort)+"/", 503)
}
