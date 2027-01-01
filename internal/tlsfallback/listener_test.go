package tlsfallback

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"homelab-gateway/internal/l4log"
)

type testRouter struct {
	target   string
	enabled  atomic.Bool
	protocol string
}

func (r *testRouter) HTTPSFallbackEnabled() bool { return r.enabled.Load() }
func (r *testRouter) HTTPSFallback(name string) (string, string) {
	if r.enabled.Load() && name == "unknown.test" {
		return r.target, r.protocol
	}
	return "", ""
}

// Split the handshake message across records as well as TCP writes.
type fragmentConn struct {
	net.Conn
	wrote bool
}

func (c *fragmentConn) Write(p []byte) (int, error) {
	if c.wrote || len(p) < 10 || p[0] != 22 {
		return c.Conn.Write(p)
	}
	c.wrote = true
	size := int(binary.BigEndian.Uint16(p[3:5]))
	if size+5 > len(p) || size <= 3 {
		return 0, errors.New("short test ClientHello")
	}
	for _, block := range [][]byte{p[5:8], p[8 : 5+size]} {
		header := [5]byte{22, p[1], p[2]}
		binary.BigEndian.PutUint16(header[3:], uint16(len(block)))
		if _, err := c.Conn.Write(header[:]); err != nil {
			return 0, err
		}
		if _, err := c.Conn.Write(block); err != nil {
			return 0, err
		}
	}
	if size+5 < len(p) {
		if _, err := c.Conn.Write(p[5+size:]); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func TestPassthroughDoesNotLoop(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "0.0.0.0:0"} {
		l, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		dest := fmt.Sprintf("127.0.0.1:%d", l.Addr().(*net.TCPAddr).Port)
		c, err := net.Dial("tcp", dest)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if !sameListener(l.Addr(), c) {
			t.Error("failed to recognize a route back to this listener")
		}
		if sameListener(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: l.Addr().(*net.TCPAddr).Port}, c) {
			t.Error("specific bind on different IP was incorrectly blocked")
		}
	}
}

type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) - 1, io.ErrShortWrite }

func TestUploadCountsReadOnShortWrite(t *testing.T) {
	n := int64(11) // already accounted for by the TLS probe
	wrote, err := io.Copy(shortWriter{}, uploadReader{strings.NewReader("more"), &n})
	if !errors.Is(err, io.ErrShortWrite) || wrote != 3 || n != 15 {
		t.Fatalf("wrote=%d read=%d: %v", wrote, n, err)
	}
}

func TestProxyV1BeforeTLS(t *testing.T) {
	up, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	base, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	router := &testRouter{target: up.Addr().String(), protocol: "v1"}
	router.enabled.Store(true)
	events := make(chan l4log.Entry, 8)
	l := WrapLogged(base, router, func(e l4log.Entry) { events <- e })
	defer l.Close()
	client, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(4 * time.Second))
	done := make(chan error, 1)
	go func() { done <- tls.Client(client, &tls.Config{ServerName: "unknown.test"}).Handshake() }()
	up.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	c, err := up.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	want := fmt.Sprintf("PROXY TCP4 127.0.0.1 127.0.0.1 %d %d\r\n", client.LocalAddr().(*net.TCPAddr).Port, l.Addr().(*net.TCPAddr).Port)
	if err != nil || line != want {
		t.Fatalf("got %q want %q err=%v", line, want, err)
	}
	if b, err := r.Peek(2); err != nil || b[0] != 22 || b[1] != 3 {
		t.Fatal("missing TLS record after v1 header")
	}
	next := func() l4log.Entry {
		t.Helper()
		select {
		case entry := <-events:
			return entry
		case <-time.After(3 * time.Second):
			t.Fatal("missing passthrough event")
			return l4log.Entry{}
		}
	}
	first := next()
	second := next()
	if first.Event != "connect" || first.SNI != "unknown.test" || first.Seq != 1 || first.UploadBytes <= 5 || first.Validate() != nil ||
		second.Event != "fallback" || second.Seq != 2 || first.ConnectionID != second.ConnectionID || second.Upstream != router.target || second.Validate() != nil {
		t.Fatalf("unexpected passthrough events %+v %+v", first, second)
	}
	if _, err := io.CopyN(io.Discard, r, first.UploadBytes); err != nil {
		t.Fatal(err)
	}
	c.(*net.TCPConn).CloseWrite()
	<-done
	client.Close()
	last := next()
	if last.Event != "close" || last.ConnectionID != first.ConnectionID || last.Seq != 3 || last.ClosedBy != "upstream" || last.UploadBytes != first.UploadBytes || last.DownloadBytes != 0 || last.Validate() != nil {
		t.Fatalf("unexpected close %+v", last)
	}
}

func TestTLSRoutingAndReplay(t *testing.T) {
	var remoteRequests atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteRequests.Add(1)
		if r.TLS.ServerName != "unknown.test" || r.Host != "unknown.test" || r.Header.Get("X-Forwarded-For") != "" {
			t.Error("forwarded TLS stream changed")
		}
		io.WriteString(w, "upstream")
	}))
	defer upstream.Close()
	router := &testRouter{target: upstream.Listener.Addr().String()}
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := Wrap(base, router)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "homeguard") })
	s := &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName == "missing.test" {
				return nil, errors.New("no grant")
			}
			return &upstream.TLS.Certificates[0], nil
		},
	}}
	go s.ServeTLS(l, "", "")
	defer s.Close()
	request := func(name, want string, fragmented bool) {
		t.Helper()
		raw, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(3 * time.Second))
		if fragmented {
			raw = &fragmentConn{Conn: raw}
		}
		c := tls.Client(raw, &tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err := c.Handshake(); err != nil {
			if want == "" {
				return
			}
			t.Fatalf("handshake %q: %v", name, err)
		}
		defer c.Close()
		if want == "" {
			t.Fatalf("unexpected success for %q", name)
		}
		if _, err = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", name); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || strings.TrimSpace(string(body)) != want {
			t.Fatalf("%q returned %q (%v)", name, body, err)
		}
	}
	request("unknown.test", "homeguard", false)
	router.enabled.Store(true)
	blocked, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()
	request("local.test", "homeguard", true)
	request("unknown.test", "upstream", true)
	request("unknown.test", "upstream", false)
	request("missing.test", "", true)
	request("127.0.0.1", "homeguard", false) // IP literals do not send SNI.
	router.enabled.Store(false)
	request("unknown.test", "homeguard", false)
	if remoteRequests.Load() != 2 {
		t.Fatal("unexpected number of upstream requests")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	blocked.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := blocked.Read(make([]byte, 1)); err == nil {
		t.Fatal("unclassified connection survived shutdown")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("shutdown leaked a slow connection")
	}
}
