package l4

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"homelab-gateway/internal/l4log"
)

type eventStream chan l4log.Entry

func logged(t *testing.T, e Engine) (*testPeer, eventStream) {
	t.Helper()
	events := make(eventStream, 32)
	e.Log = func(row l4log.Entry) {
		if err := row.Validate(); err != nil {
			t.Errorf("invalid %s event: %+v", row.Event, row)
		}
		events <- row
	}
	return gateway(t, e), events
}

func (s eventStream) read(t *testing.T, events ...string) []l4log.Entry {
	t.Helper()
	rows := make([]l4log.Entry, len(events))
	for i, event := range events {
		select {
		case row := <-s:
			rows[i] = row
			if row.Seq != i+1 || row.Event != event || row.ConnectionID != rows[0].ConnectionID ||
				!row.Started.Equal(rows[0].Started) || row.At.Before(row.Started) ||
				i > 0 && (row.DurationUS < rows[i-1].DurationUS || row.UploadBytes < rows[i-1].UploadBytes || row.DownloadBytes < rows[i-1].DownloadBytes) {
				t.Fatalf("bad event sequence, wanted %v, got %+v", events, rows)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("missing %s event after %+v", event, rows[:i])
		}
	}
	return rows
}

func TestLogDirectTCPHalfClose(t *testing.T) {
	reply := tcpReply(t, "127.0.0.1:0", "server")
	g, events := logged(t, Engine{Listener: Listener{Direct: target(reply)}})
	client := g.dial(t)
	expect(t, client, "server")
	finishExchange(t, client, "request", "request")
	rows := events.read(t, "connect", "close")
	start, end := rows[0], rows[1]
	if start.Result != "direct" || start.Upstream != reply.address || start.Source != start.Peer ||
		end.ClosedBy != "client" || end.Reason != "half_close" || end.UploadBytes != 7 || end.DownloadBytes != 13 {
		t.Fatalf("bad direct counts or first FIN: %+v", rows)
	}
	// The upstream can also half-close first and still receive a response.
	up := listenPeer(t, "127.0.0.1:0", func(_ context.Context, c net.Conn) {
		defer c.Close()
		io.WriteString(c, "banner")
		closeWrite(c)
		b, err := io.ReadAll(c)
		if err != nil || string(b) != "ok" {
			t.Errorf("missing response after peer FIN: %q (%v)", b, err)
		}
	})
	next, events := logged(t, Engine{Listener: Listener{Direct: target(up)}})
	client = next.dial(t)
	expect(t, client, "banner")
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("missing FIN: %v", err)
	}
	send(t, client, "ok")
	client.CloseWrite()
	last := events.read(t, "connect", "close")[1]
	if last.ConnectionID == end.ConnectionID || last.ClosedBy != "upstream" || last.UploadBytes != 2 || last.DownloadBytes != 6 {
		t.Fatalf("bad upstream FIN: %+v", last)
	}
}

func TestLogFallbacksAndEarlyDisconnect(t *testing.T) {
	reply := tcpReply(t, "127.0.0.1:0", "ok")
	g, events := logged(t, Engine{
		Listener: Listener{WaitMS: 250, Empty: target(reply), Unknown: target(reply), Rules: []Rule{{Action: "forward", Feature: "foo", Target: target(reply)}}},
		Features: map[string]Feature{"foo": {Name: "example", Kind: "text", Value: "foobar"}},
	})
	c := g.dial(t)
	expect(t, c, "ok")
	finishExchange(t, c, "response", "response")
	rows := events.read(t, "connect", "fallback", "close")
	if rows[0].Result != "empty" || rows[0].Reason != "empty_timeout" || rows[0].UploadBytes != 0 || rows[1].Upstream != reply.address ||
		rows[2].UploadBytes != 8 || rows[2].DownloadBytes != 10 {
		t.Fatalf("wrong zero-byte fallback: %+v", rows)
	}
	finishExchange(t, g.dial(t), "other", "okother")
	rows = events.read(t, "connect", "fallback", "close")
	if rows[0].Result != "unmatched" || rows[0].Reason != "no_match" || rows[0].Upstream != "" ||
		rows[1].Upstream != reply.address || rows[2].UploadBytes != 5 {
		t.Fatalf("wrong unknown fallback: %+v", rows)
	}
	finishExchange(t, g.dial(t), "foobar", "okfoobar")
	rows = events.read(t, "connect", "close")
	if rows[0].Protocol != "example" || rows[0].Rule != "TCP #1" || rows[1].UploadBytes != 6 {
		t.Fatalf("wrong feature or replayed bytes counted twice: %+v", rows)
	}
	for _, tc := range []struct {
		hello, stage, result, reason, by string
		fin                              bool
	}{
		{"", "tcp", "closed", "eof", "client", true},
		{"foo", "tcp", "incomplete", "incomplete", "client", true},
		{"fo", "tcp", "incomplete", "timeout", "gateway", false},
		{"\x16\x03\x01\x00\x30", "tls", "incomplete", "incomplete", "client", true},
		{"\x16\x03\x01\x00\x30", "tls", "incomplete", "timeout", "gateway", false},
		{"\x16\x03\x01\xff\xff", "tls", "invalid", "invalid_handshake", "gateway", false},
	} {
		c := g.dial(t)
		if tc.hello != "" {
			send(t, c, tc.hello)
		}
		if tc.fin {
			c.CloseWrite()
		}
		expectClosed(t, c)
		rows = events.read(t, "connect", "close")
		if rows[0].Stage != tc.stage || rows[0].Result != tc.result || rows[0].Reason != tc.reason ||
			rows[1].ClosedBy != tc.by || rows[1].UploadBytes != int64(len(tc.hello)) {
			t.Fatalf("wrong closure for %+v: %+v", tc, rows)
		}
	}
	if reply.hits.Load() != 3 {
		t.Fatal("disconnect reached a fallback")
	}
}

// Cross-check against wire bytes counted independently by the client,
// including extra TLS record headers and the trusted PROXY preamble.
type wireCounter struct {
	net.Conn
	sent, received atomic.Int64
}

func (c *wireCounter) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.received.Add(int64(n))
	return n, err
}
func (c *wireCounter) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.sent.Add(int64(n))
	return n, err
}
func TestLogTLSAndProxyWireCounts(t *testing.T) {
	up := tcpReply(t, "127.0.0.1:0", "")
	cert := selfSigned(t, x509.ExtKeyUsageServerAuth, "mix.test")
	rule := Rule{Action: "terminate", Certificate: "server", Negotiate: []string{"mqtt", "h2"}, Inner: []Rule{
		{Action: "forward", Name: "broker", ALPN: []string{"mqtt"}, Target: target(up)},
	}, Unknown: target(up)}
	e := Engine{
		Listener:     Listener{TLS: []Rule{rule}, Proxy: "auto", Trusted: []string{"127.0.0.1"}},
		Certificates: map[string]tls.Certificate{"server": cert},
	}
	g, events := logged(t, e)
	for _, known := range []bool{true, false} {
		raw := &wireCounter{Conn: g.dial(t)}
		send(t, raw, proxyHeader)
		offered := []string{"h2", "mqtt"}
		want, proto := []string{"connect", "detected", "close"}, "mqtt"
		if !known {
			offered = offered[:1]
			want, proto = []string{"connect", "detected", "fallback", "close"}, "h2"
		}
		c := tls.Client(&splitHello{Conn: raw}, &tls.Config{RootCAs: trustOnly(cert), ServerName: "mix.test", NextProtos: offered})
		finishExchange(t, c, "message", "message")
		rows := events.read(t, want...)
		first, inner, last := rows[0], rows[1], rows[len(rows)-1]
		if first.Peer != raw.LocalAddr().String() || first.Source != "192.0.2.19:3821" ||
			first.Rule != "TLS #1" || first.SNI != "mix.test" || first.ALPN != "" || !slices.Equal(first.OfferedALPN, offered) ||
			inner.Stage != "inner" || inner.ALPN != proto || known && inner.Rule != "broker" || last.Upstream != up.address ||
			last.UploadBytes != raw.sent.Load() || last.DownloadBytes != raw.received.Load() || last.ClosedBy != "client" {
			t.Fatalf("TLS wire counts sent=%d received=%d; %+v", raw.sent.Load(), raw.received.Load(), rows)
		}
	}
	bad := g.dial(t)
	send(t, bad, "not a header")
	expectClosed(t, bad)
	rows := events.read(t, "connect", "close")
	if rows[0].Stage != "proxy" || rows[0].Peer != rows[0].Source || rows[1].Reason != "invalid_proxy" {
		t.Fatalf("accepted invalid proxy source: %+v", rows)
	}
}

func TestLogWebHandoffLifetime(t *testing.T) {
	cert := selfSigned(t, x509.ExtKeyUsageServerAuth, "web.test")
	handed := make(chan net.Conn, 1)
	g, events := logged(t, Engine{
		Listener:     Listener{TLS: []Rule{{Action: "terminate", Certificate: "test", Negotiate: []string{"h2"}, Inner: []Rule{{Action: "homeguard-http"}}}}},
		Certificates: map[string]tls.Certificate{"test": cert},
		Web:          func(c net.Conn, _ *tls.ConnectionState, _ bool) { handed <- c },
	})
	c := connectTLS(t, g, cert, "web.test", "h2")
	var conn net.Conn
	select {
	case conn = <-handed:
	case <-time.After(2 * time.Second):
		t.Fatal("missing web handoff")
	}
	defer conn.Close()
	d, ok := conn.(*Decrypted)
	if !ok || d.State.NegotiatedProtocol != "h2" || d.Certificate != "test" {
		t.Fatal("lost decrypted connection")
	}
	if _, ok := d.Conn.(*tls.Conn); !ok {
		t.Fatal("replaced TLS type")
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	send(t, c, "request")
	expect(t, conn, "request")
	c.CloseWrite()
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected close_notify: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("web closed early: %d events", len(events))
	}
	send(t, conn, "response")
	expect(t, c, "response")
	conn.Close()
	conn.Close()
	rows := events.read(t, "connect", "detected", "close")
	if len(events) != 0 || rows[1].Reason != "web_handoff" || rows[2].Stage != "web" || rows[2].ClosedBy != "client" ||
		rows[2].DownloadBytes <= rows[1].DownloadBytes || rows[2].UploadBytes <= rows[1].UploadBytes {
		t.Fatalf("incorrect web lifetime: %+v", rows)
	}
}

func TestLogNoRouteLoopAndCancel(t *testing.T) {
	g, events := logged(t, Engine{})
	c := g.dial(t)
	send(t, c, "opaque")
	expectClosed(t, c)
	rows := events.read(t, "connect", "fallback", "close")
	if rows[2].ClosedBy != "gateway" || rows[2].Reason != "no_route" {
		t.Fatalf("wrong unmatched rejection: %+v", rows)
	}
	loop, events := logged(t, Engine{Listener: Listener{Direct: target(g)}, IsLoop: func(net.Addr) bool { return true }})
	expectClosed(t, loop.dial(t))
	end := events.read(t, "connect", "close")[1]
	if end.ClosedBy != "gateway" || end.Reason != "loop" {
		t.Fatalf("wrong loop rejection: %+v", end)
	}
	up := tcpReply(t, "127.0.0.1:0", "connected")
	logs := make(eventStream, 8)
	engine := Engine{Listener: Listener{Direct: target(up)}, Log: func(row l4log.Entry) {
		if err := row.Validate(); err != nil {
			t.Errorf("rejected log: %+v", row)
		}
		logs <- row
	}}
	client, server := tcpPair(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go engine.Serve(ctx, server)
	expect(t, client, "connected")
	cancel()
	expectClosed(t, client)
	end = logs.read(t, "connect", "close")[1]
	if end.ClosedBy != "gateway" || end.Reason != "cancelled" {
		t.Fatalf("wrong cancellation: %+v", end)
	}
}

func TestLogReadWriteAttribution(t *testing.T) {
	for _, tc := range []struct{ op, src, by string }{{"write", "upstream", "client"}, {"write", "client", "upstream"}, {"read", "upstream", "upstream"}, {"read", "client", "client"}, {"splice", "client", "unknown"}} {
		ob := observedConn{ctx: t.Context()}
		ob.copyEnd(tc.src, &net.OpError{Op: "readfrom", Err: &net.OpError{Op: tc.op, Err: errors.New("test")}})
		ob.copyEnd("client", nil)
		if first := ob.first.Load(); first == nil || first.by != tc.by || first.result != "error" {
			t.Fatalf("bad attribution: %+v -> %+v", tc, first)
		}
	}
}

func TestLogPassthroughAndFailedHandshake(t *testing.T) {
	cert := selfSigned(t, x509.ExtKeyUsageServerAuth, "other.test", "rule.test", "term.test")
	up := tlsReply(t, cert, "up")
	g, events := logged(t, Engine{
		Listener: Listener{
			TLS: []Rule{
				{Action: "forward", Name: "raw", SNI: "rule.test", Target: target(up)},
				{Action: "terminate", SNI: "term.test", Certificate: "server", Negotiate: []string{"mqtt"}, Target: target(up)},
			},
			TLSFallback: target(up), NoSNI: target(up),
		},
		Certificates: map[string]tls.Certificate{"server": cert},
	})
	// A long untrusted offer is bounded for logging only. Match/forward
	// still uses the entire ClientHello, including the final valid ALPN.
	offer := []string{"a\nb"}
	for range 20 {
		offer = append(offer, "p")
	}
	offer = append(offer, "mqtt")
	c := connectTLS(t, g, cert, "rule.test", offer...)
	finishExchange(t, c, "raw", "up/rule.test/mqtt/raw")
	rows := events.read(t, "connect", "close")
	if rows[0].Reason != "passthrough" || rows[0].Rule != "raw" || rows[0].OfferedALPN[0] != "a?b" ||
		len(rows[0].OfferedALPN) >= len(offer) || rows[1].ALPN != "" {
		t.Fatalf("passthrough reported an unobserved negotiation or unbounded metadata: %+v", rows)
	}
	for _, tt := range []struct{ name, sni, reason string }{{"other.test", "other.test", "no_match"}, {"127.0.0.1", "", "no_sni"}} {
		c := connectTLS(t, g, cert, tt.name, "mqtt")
		finishExchange(t, c, "data", "up/"+tt.sni+"/mqtt/data")
		rows = events.read(t, "connect", "fallback", "close")
		if rows[0].SNI != tt.sni || rows[0].Reason != tt.reason || rows[1].Upstream != up.address || rows[1].Stage != "tls" {
			t.Fatalf("incorrect TLS fallback: %+v", rows)
		}
	}
	tlsRejected(t, g, cert, "term.test", "other")
	rows = events.read(t, "connect", "close")
	if rows[0].Reason != "terminate" || rows[1].Reason != "tls_handshake" || up.hits.Load() != 3 {
		t.Fatalf("handshake failure retried: %+v", rows)
	}
	badName := &Target{TLS: true, ServerName: "wrong.test", Address: up.address, Trust: "private"}
	bad, events := logged(t, Engine{Listener: Listener{Direct: badName}, Trust: map[string]*x509.CertPool{"private": trustOnly(cert)}})
	expectClosed(t, bad.dial(t))
	rows = events.read(t, "connect", "close")
	if rows[1].ClosedBy != "gateway" || rows[1].Reason != "upstream_tls" || rows[1].Upstream != up.address {
		t.Fatalf("wrong upstream certificate rejection: %+v", rows)
	}
}

func TestLogUploadAfterFailedUpstreamWrite(t *testing.T) {
	client, a := tcpPair(t)
	b, _ := tcpPair(t)
	// Closing the write half before the copy forces a real failed write.
	if err := b.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	trace := new(Engine).observe(t.Context(), a)
	const payload = "buffer"
	send(t, client, payload)
	client.CloseWrite()
	err := trace.copyTo(b, trace)
	trace.copyEnd("client", err)
	end := trace.first.Load()
	if err == nil || trace.up.Load() != int64(len(payload)) || end.by == "client" || end.result != "error" {
		t.Fatalf("last read buffer missing or blamed on the client: %d bytes, %+v (%v)", trace.up.Load(), end, err)
	}
}

type oneWebConn struct {
	conn     net.Conn
	accepted bool
}

func (l *oneWebConn) Accept() (net.Conn, error) {
	if l.accepted {
		return nil, io.EOF
	}
	l.accepted = true
	return l.conn, nil
}
func (l *oneWebConn) Addr() net.Addr { return l.conn.LocalAddr() }
func (l *oneWebConn) Close() error   { return nil }

func TestLogHTTPKeepAlive(t *testing.T) {
	// net/http starts and interrupts speculative reads on persistent
	// connections. These internal read deadlines must not be logged as
	// a gateway timeout, nor should Serve returning close the trace.
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	})}
	t.Cleanup(func() { srv.Close() })
	g, events := logged(t, Engine{
		Listener: Listener{Rules: []Rule{{Action: "homeguard-http"}}},
		Web:      func(c net.Conn, _ *tls.ConnectionState, _ bool) { srv.Serve(&oneWebConn{conn: c}) },
	})
	raw := g.dial(t)
	c := &wireCounter{Conn: raw}
	reader := bufio.NewReader(c)
	for range 2 {
		send(t, c, "GET / HTTP/1.1\r\nHost: web.test\r\n\r\n")
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != "ok" || len(events) != 1 {
			t.Fatalf("premature close or failed request: %d events, %q (%v)", len(events), body, err)
		}
	}
	raw.CloseWrite()
	expectClosed(t, raw)
	rows := events.read(t, "connect", "close")
	last := rows[1]
	if last.ClosedBy != "client" || last.Reason != "eof" || last.UploadBytes != c.sent.Load() || last.DownloadBytes != c.received.Load() {
		t.Fatalf("wrong keep-alive outcome; got %+v, client sent %d received %d", rows, c.sent.Load(), c.received.Load())
	}
}
