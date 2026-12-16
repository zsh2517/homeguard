package integration

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
)

// A gateway's local configuration is authoritative. A cached report is
// useful offline, but must never confer permission to run a command.
func TestNodeConfigReporting(t *testing.T) {
	current, fixture := os.Getenv("GATEWAY_TEST_BINARY"), os.Getenv("GATEWAY_TEST_UPGRADE_BINARY")
	if runtime.GOOS != "linux" || current == "" || fixture == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires Linux binaries and isolated PostgreSQL")
	}
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	port := availablePort(t)
	stopController := startTestControllerAt(t, current, "", port)
	origin := fmt.Sprintf("http://localhost:%d", port)
	rpc := fmt.Sprintf("http://127.0.0.1:%d", port)
	admin := browser(t)
	request(t, admin, "POST", origin+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	page := request(t, admin, "GET", origin+"/nodes", nil, 200)
	csrf := formValue(t, page, "csrf_token")
	name := "report-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	created := request(t, admin, "POST", origin+"/nodes", url.Values{"csrf_token": {csrf}, "name": {name}}, 201)
	token := regexp.MustCompile(`id="node-token"[^>]*value="([^"]+)"`).FindSubmatch(created.body)
	if token == nil {
		t.Fatal("missing node credential")
	}
	var id int64
	if err := db.QueryRow("SELECT id FROM gateway_nodes WHERE name=$1 AND deleted_at IS NULL", name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	node := origin + "/nodes/" + strconv.FormatInt(id, 10)
	commands := *admin
	commands.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	trigger := func(action string, expected int) {
		t.Helper()
		request(t, &commands, "POST", node+"/"+action, url.Values{"csrf_token": {csrf}}, expected)
	}
	dir := t.TempDir()
	binDir, cfg := filepath.Join(dir, "bin"), filepath.Join(dir, "homeguard.toml")
	if err := os.Mkdir(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(binDir, "homeguard")
	src, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, src, 0755); err != nil {
		t.Fatal(err)
	}
	rawVersion, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	version := strings.TrimSpace(string(rawVersion))
	workerPort := availablePort(t)
	listen := fmt.Sprintf("127.0.0.1:%d", workerPort)
	type config struct {
		allowUpgrade, allowRestart bool
		unsafeDirectory            bool
	}
	start := func(c config) <-chan error {
		t.Helper()
		// Only make the isolated bin subdirectory group-writable. The
		// enclosing private test directory and the TOML remain untouched.
		mode := os.FileMode(0700)
		if c.unsafeDirectory {
			mode = 0770
		}
		if err := os.Chmod(binDir, mode); err != nil {
			t.Fatal(err)
		}
		data := fmt.Appendf(nil, "[app]\nallowUpgrade=%t\nallowRestart=%t\n[gateway]\nlisten=%q\ncontrol_url=%q\ncontrol_token=%q\n", c.allowUpgrade, c.allowRestart, listen, rpc, string(token[1]))
		if err := os.WriteFile(cfg, data, 0600); err != nil {
			t.Fatal(err)
		}
		exit := startManagedTestProcess(t, bin, cfg)
		waitNodeStatus(t, admin, fmt.Sprintf("http://unassigned.test:%d/", workerPort), 404)
		return exit
	}
	// The report must not include the gateway's connection settings.
	checkPublic := func(raw []byte) {
		t.Helper()
		for _, value := range []string{string(token[1]), "control_token", listen, rpc} {
			if bytes.Contains(raw, []byte(value)) {
				t.Fatal("node report exposed private gateway configuration")
			}
		}
	}
	type snapshot struct {
		Status     string
		CanRestart bool
		Upgrade    struct {
			Available bool
			Version   string
		}
		Config struct{ Local, ReportedAt string }
	}
	wait := func(online bool, c config) {
		t.Helper()
		state, local := "离线", "禁止"
		if online {
			state = "在线"
		}
		if c.allowUpgrade {
			local = "允许"
		}
		available := online && c.allowUpgrade && !c.unsafeDirectory
		deadline := time.Now().Add(10 * time.Second)
		var row snapshot
		for time.Now().Before(deadline) {
			raw := request(t, admin, "GET", origin+"/nodes/status", nil, 200).body
			checkPublic(raw)
			var rows map[int64]snapshot
			if err := json.Unmarshal(raw, &rows); err != nil {
				t.Fatal(err)
			}
			row = rows[id]
			if row.Status == state && row.Upgrade.Available == available && row.CanRestart == (online && c.allowRestart) &&
				row.Config.Local == local && row.Config.ReportedAt != "" && row.Upgrade.Version == version {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("gateway failed to report %s / %s, got %+v", state, local, row)
	}
	readReport := func(c config) time.Time {
		t.Helper()
		var raw []byte
		var at time.Time
		err := db.QueryRow(`SELECT reported_config, config_reported_at FROM gateway_nodes WHERE id=$1`, id).Scan(&raw, &at)
		if err != nil {
			t.Fatal(err)
		}
		checkPublic(raw)
		var report store.NodeReport
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		if report.Legacy || report.CanRestart != c.allowRestart || report.AllowUpgrade != c.allowUpgrade ||
			report.Version != version || report.OS != runtime.GOOS || report.Arch != runtime.GOARCH {
			t.Fatalf("wrong persisted node report: %+v", report)
		}
		wantIssue := ""
		if !c.allowUpgrade {
			wantIssue = "local_disabled"
		} else if c.unsafeDirectory {
			wantIssue = "permissions"
		}
		if report.UpgradeIssue != wantIssue {
			t.Fatalf("reported update restriction %q, want %q", report.UpgradeIssue, wantIssue)
		}
		return at
	}
	var last time.Time
	for _, c := range []config{
		{allowRestart: true},
		{allowUpgrade: true, allowRestart: true},
		{allowRestart: true},
		{allowUpgrade: true, allowRestart: true, unsafeDirectory: true},
	} {
		exit := start(c)
		wait(true, c)
		at := readReport(c)
		if !at.After(last) {
			t.Fatal("gateway startup did not refresh its report")
		}
		last = at
		if c.allowUpgrade && !c.unsafeDirectory {
			// A duplicate using legacy metadata cannot replace this active
			// session, turn off the update button or alter the stored report.
			requireDuplicateRejected(t, strings.TrimPrefix(rpc, "http://"), string(token[1]))
			wait(true, c)
			if !readReport(c).Equal(at) {
				t.Fatal("duplicate gateway changed the last report time")
			}
		} else {
			trigger("upgrade", 409)
		}
		trigger("restart", 303)
		requireRestart(t, exit)
		wait(false, c)
		trigger("upgrade", 409)
		if c.allowUpgrade && !c.unsafeDirectory {
			// Offline display must survive losing all in-memory stream state.
			stopController()
			startTestControllerAt(t, current, "", port)
			wait(false, c)
			if !readReport(c).Equal(at) {
				t.Fatal("controller restart changed the last report time")
			}
			trigger("upgrade", 409)
		}
	}
	// Declining a standalone restart must not prevent the restart that
	// completes a separately authorized binary replacement.
	upgradeOnly := config{allowUpgrade: true}
	exit := start(upgradeOnly)
	wait(true, upgradeOnly)
	readReport(upgradeOnly)
	trigger("restart", 409)
	trigger("upgrade", 303)
	requireRestart(t, exit)
	newVersion, err := exec.Command(bin, "version").Output()
	if err != nil || bytes.Equal(rawVersion, newVersion) {
		t.Fatal("upgrade-only worker did not install the new binary")
	}
	submitForm(t, admin, page, node+"/delete", url.Values{})
}

func requireDuplicateRejected(t *testing.T, addr, token string) {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, nodelink.ServicePrefix+"Connect")
	if err == nil {
		err = stream.RecvMsg(new(wrapperspb.BytesValue))
	}
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("expected duplicate session rejection, got %v", status.Code(err))
	}
}
