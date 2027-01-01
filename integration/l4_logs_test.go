package integration

import (
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Check the real, authenticated path from a worker without database
// credentials to a separate control process and its administrator UI.
func TestL4LogLifecycle(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" || os.Getenv("GATEWAY_TEST_LEGACY_GATEWAY") != "" {
		t.Skip("requires a current gateway and an isolated migrated PostgreSQL database")
	}
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	control := startNodeTestControl(t, exe, "")
	admin := browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	page := request(t, admin, "GET", control+"/nodes", nil, 200)
	csrf := formValue(t, page, "csrf_token")
	created := request(t, admin, "POST", control+"/nodes", url.Values{"csrf_token": {csrf}, "name": {"log-" + strconv.FormatInt(time.Now().UnixNano(), 36)}}, 201)
	token := regexp.MustCompile(`id="node-token"[^>]*value="([^"]+)"`).FindSubmatch(created.body)
	id := regexp.MustCompile(`href="/nodes/([0-9]+)/install"`).FindSubmatch(created.body)
	if token == nil || id == nil {
		t.Fatal("missing independent node")
	}
	worker, _ := strconv.ParseInt(string(id[1]), 10, 64)
	node := control + "/nodes/" + string(id[1])
	t.Cleanup(func() { submitForm(t, admin, page, node+"/delete", url.Values{}) })

	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	port := availablePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	rpc := strings.Replace(control, "localhost", "127.0.0.1", 1)
	runNodeTestProcess(t, exe, fmt.Sprintf("[gateway]\nlisten=%q\nhttp_port_more_protocol=true\ncontrol_url=%q\ncontrol_token=%q\n", addr, rpc, string(token[1])), true)
	waitNodeStatus(t, browser(t), fmt.Sprintf("http://missing.test:%d/", port), 404)
	cfg := fmt.Sprintf(`{"listeners":[{"kind":"http","address":%q,"wait_ms":150,"rules":[{"action":"homeguard-http"}],"empty":{"address":%q},"unknown":{"address":%q}}]}`, addr, upstream.Addr().String(), upstream.Addr().String())
	request(t, admin, "POST", node+"/l4", url.Values{"csrf_token": {csrf}, "revision": {"0"}, "config": {cfg}}, 204)
	wait := func(check func() bool) {
		t.Helper()
		for until := time.Now().Add(6 * time.Second); time.Now().Before(until); time.Sleep(30 * time.Millisecond) {
			if check() {
				return
			}
		}
		t.Fatal("timed out waiting for controller")
	}
	wait(func() bool {
		var ok bool
		if err := db.QueryRow("SELECT l4_applied=1 FROM gateway_nodes WHERE id=$1", worker).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	})
	var previous string
	for _, hello := range []string{"", "\x87private-test-data"} {
		reason := "empty_timeout"
		if hello != "" {
			reason = "no_match"
		}
		client, err := net.DialTimeout("tcp4", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		peer := client.LocalAddr().String()
		client.SetDeadline(time.Now().Add(10 * time.Second))
		if hello != "" {
			if _, err := io.WriteString(client, hello); err != nil {
				t.Fatal(err)
			}
		}
		upstream.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
		server, err := upstream.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		server.SetDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, len(hello))
		if _, err = io.ReadFull(server, buf); err != nil || string(buf) != hello {
			t.Fatal("prefix replay failed")
		}
		var uuid string
		// Both records must be visible while the tunnel is still open.
		wait(func() bool {
			var events, reasons string
			err := db.QueryRow(`SELECT connection_id::text,string_agg(event,',' ORDER BY seq),string_agg(reason,',' ORDER BY seq)
 FROM l4_logs WHERE node_id=$1 AND peer=$2 GROUP BY connection_id HAVING count(*)>=2`, worker, peer).Scan(&uuid, &events, &reasons)
			if err == sql.ErrNoRows {
				return false
			}
			if err != nil || events != "connect,fallback" || reasons != reason+","+reason || uuid == previous {
				t.Fatalf("unexpected active connection %s %s %s %v", uuid, events, reasons, err)
			}
			return true
		})
		previous = uuid
		if _, err = io.WriteString(server, "hello"); err != nil {
			t.Fatal(err)
		}
		if err = server.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(client)
		if err != nil || string(data) != "hello" {
			t.Fatalf("reply %q: %v", data, err)
		}
		client.Close()
		if _, err = io.ReadAll(server); err != nil {
			t.Fatal(err)
		}
		server.Close()
		wait(func() bool {
			var by string
			var up, down, us int64
			err := db.QueryRow(`SELECT closed_by,upload_bytes,download_bytes,duration_us FROM l4_logs
 WHERE node_id=$1 AND connection_id=$2 AND seq=3 AND event='close'`, worker, uuid).Scan(&by, &up, &down, &us)
			if err == sql.ErrNoRows {
				return false
			}
			if err != nil || by != "upstream" || up != int64(len(hello)) || down != 5 || us <= 0 || (hello == "" && us < 140000) {
				t.Fatalf("unexpected close %s %d %d %d %v", by, up, down, us, err)
			}
			return true
		})
		body := string(request(t, admin, "GET", control+"/l4-logs?event=close&connection_id="+uuid, nil, 200).body)
		for _, value := range []string{uuid, reason, "第 1 条", "第 2 条", "第 3 条", "上游", "客户端上传", "平均", "B/s"} {
			if !strings.Contains(body, value) {
				t.Fatalf("missing %q in timeline", value)
			}
		}
		if strings.Contains(body, "private-test-data") {
			t.Fatal("payload leaked into logs")
		}
	}
	request(t, admin, "GET", control+"/l4-logs?connection_id=invalid", nil, 400)
}
