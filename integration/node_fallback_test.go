package integration

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Only permit TLS to start after the proxy has identified the original
// loopback TCP connection, including the gateway's inbound listening port.
type fallbackV2Listener struct {
	net.Listener
	port int
}

func (l fallbackV2Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	var h [28]byte
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err = io.ReadFull(c, h[:]); err != nil {
		c.Close()
		return nil, err
	}
	c.SetReadDeadline(time.Time{})
	const prefix = "\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\x7f\x00\x00\x01\x7f\x00\x00\x01"
	if string(h[:24]) != prefix || binary.BigEndian.Uint16(h[24:26]) == 0 || int(binary.BigEndian.Uint16(h[26:])) != l.port {
		c.Close()
		return nil, fmt.Errorf("unexpected PROXY v2 header %x", h)
	}
	return c, nil
}

func TestNodeFallback(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" || os.Getenv("GATEWAY_TEST_LEGACY_GATEWAY") != "" {
		t.Skip("requires a current gateway and an isolated migrated PostgreSQL database")
	}
	control := startNodeTestControl(t, exe, "")
	admin := browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	tag := strconv.FormatInt(time.Now().UnixNano(), 36)
	page := request(t, admin, "GET", control+"/nodes", nil, 200)
	created := request(t, admin, "POST", control+"/nodes", url.Values{
		"csrf_token": {formValue(t, page, "csrf_token")}, "name": {"fallback-" + tag},
	}, 201)
	token := regexp.MustCompile(`id="node-token"[^>]*value="([^"]+)"`).FindSubmatch(created.body)
	id := regexp.MustCompile(`href="/nodes/([0-9]+)/install"`).FindSubmatch(created.body)
	if token == nil || id == nil {
		t.Fatal("missing worker credentials or install link")
	}
	workerID, err := strconv.ParseInt(string(id[1]), 10, 64)
	if err != nil || workerID <= 1 {
		t.Fatal("missing independent worker ID")
	}
	node := control + "/nodes/" + string(id[1])
	t.Cleanup(func() { submitForm(t, admin, page, node+"/delete", url.Values{}) })

	httpPort, tlsPort := availablePort(t), availablePort(t)
	for tlsPort == httpPort {
		tlsPort = availablePort(t)
	}
	rpc := strings.Replace(control, "localhost", "127.0.0.1", 1)
	runNodeTestProcess(t, exe, fmt.Sprintf("[gateway]\nlisten='127.0.0.1:%d'\nhttps_listen='127.0.0.1:%d'\ncontrol_url=%q\ncontrol_token=%q\n", httpPort, tlsPort, rpc, string(token[1])), true)
	waitNodeStatus(t, browser(t), fmt.Sprintf("http://missing.test:%d/", httpPort), 404)
	settings := node + "/settings"
	legacy := request(t, admin, "GET", node+"/fallback", nil, 200)
	if legacy.url.Path != "/nodes/"+string(id[1])+"/settings" || !bytes.Contains(legacy.body, []byte(`id="fallback"`)) {
		t.Fatal("old fallback link did not lead to node settings")
	}
	save := func(httpURL, tlsAddr, proto string) {
		t.Helper()
		form := request(t, admin, "GET", settings, nil, 200)
		result := submitForm(t, admin, form, node+"/fallback", url.Values{
			"http_url": {httpURL}, "https_addr": {tlsAddr}, "proxy_protocol": {proto},
		})
		if result.url.Path != legacy.url.Path || result.url.Query().Get("saved") != "fallback" || !bytes.Contains(result.body, []byte("节点回退设置已保存")) {
			t.Fatalf("unexpected save redirect: %s", result.url)
		}
	}

	known := "known-" + tag + ".example.com"
	unknown := "unknown-" + tag + ".example.com"
	knownURL := fmt.Sprintf("http://%s:%d", known, httpPort)
	httpHost := fmt.Sprintf("%s:%d", unknown, httpPort)
	httpURL := "http://" + httpHost + "/one%2Ftwo?a=3"
	tlsHost := fmt.Sprintf("%s:%d", unknown, tlsPort)
	tlsURL := "https://" + tlsHost + "/"
	assigned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "assigned") }))
	defer assigned.Close()
	payload := map[string]any{"name": known, "public_url": knownURL, "upstream_url": assigned.URL, "policy": "public", "enabled": true, "node_ids": []int64{workerID}}
	var row site
	if err := json.Unmarshal(request(t, admin, "POST", control+"/api/sites", payload, 201).body, &row); err != nil || row.ID == 0 {
		t.Fatal("cannot create assigned site")
	}
	t.Cleanup(func() { request(t, admin, "DELETE", control+"/api/sites/"+strconv.FormatInt(row.ID, 10), nil, 204) })

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s %s", r.Host, r.RequestURI, r.Header.Get("X-Forwarded-For"))
	}))
	defer plain.Close()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s %q", r.TLS.ServerName, r.Host, r.Header.Get("X-Forwarded-For"))
	})
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	// The httptest certificate covers *.example.com. Keep certificate
	// verification enabled while routing all test connections to loopback.
	tr := secure.Client().Transport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", "127.0.0.1:"+port)
	}
	visitor := &http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	check := func(target, want string) {
		t.Helper()
		got := request(t, visitor, "GET", target, nil, 200)
		if !bytes.Equal(got.body, []byte(want)) {
			t.Fatalf("%s returned %q, want %q", target, got.body, want)
		}
	}
	denyTLS := func(host string) {
		t.Helper()
		if resp, err := visitor.Get(fmt.Sprintf("https://%s:%d/", host, tlsPort)); err == nil {
			resp.Body.Close()
			t.Fatalf("unexpected TLS route for %s", host)
		}
	}
	save(plain.URL, "", "")
	check(httpURL, httpHost+" /one%2Ftwo?a=3 127.0.0.1")
	denyTLS(unknown)
	save(plain.URL, secure.Listener.Addr().String(), "")
	check(knownURL, "assigned")
	check(httpURL, httpHost+" /one%2Ftwo?a=3 127.0.0.1")
	check(tlsURL, unknown+" "+tlsHost+" \"\"")
	denyTLS(known)       // Registered, but it has no gateway certificate.
	denyTLS("127.0.0.1") // No SNI.

	withProxy := httptest.NewUnstartedServer(handler)
	withProxy.Listener = fallbackV2Listener{withProxy.Listener, tlsPort}
	withProxy.StartTLS()
	defer withProxy.Close()
	save("", withProxy.Listener.Addr().String(), "v2")
	request(t, visitor, "GET", httpURL, nil, 404)
	check(tlsURL, unknown+" "+tlsHost+" \"\"")
	save("", "", "")
	denyTLS(unknown)
	check(knownURL, "assigned")
}
