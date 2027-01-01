package l4

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Use real TCP listeners so FIN, deadlines, peer addresses and read-ahead are
// observable, including the case where a fallback should see zero connections.
type testPeer struct {
	address string
	hits    atomic.Int32
}

func listenPeer(t *testing.T, bind string, serve func(context.Context, net.Conn)) *testPeer {
	t.Helper()
	l, err := net.Listen("tcp", bind)
	if err != nil {
		if bind == "[::1]:0" {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		t.Fatal(err)
	}
	p := &testPeer{address: l.Addr().String()}
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.hits.Add(1)
			wg.Go(func() {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				serve(ctx, c)
			})
		}
	})
	t.Cleanup(func() { cancel(); l.Close(); wg.Wait() })
	return p
}

func gateway(t *testing.T, e Engine) *testPeer {
	t.Helper()
	return listenPeer(t, "127.0.0.1:0", e.Serve)
}
func (p *testPeer) dial(t *testing.T) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp", p.address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(4 * time.Second))
	return c.(*net.TCPConn)
}

func tcpReply(t *testing.T, bind, tag string) *testPeer {
	t.Helper()
	return listenPeer(t, bind, func(_ context.Context, c net.Conn) {
		defer c.Close()
		if _, err := io.WriteString(c, tag); err != nil {
			return
		}
		b, err := io.ReadAll(c)
		if err == nil {
			c.Write(b)
		}
	})
}

func target(p *testPeer) *Target { return &Target{Address: p.address} }

func send(t *testing.T, c net.Conn, body string) {
	t.Helper()
	if _, err := io.WriteString(c, body); err != nil {
		t.Fatal(err)
	}
}

func expect(t *testing.T, c net.Conn, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
		t.Fatalf("response %q, want %q (err %v)", got, want, err)
	}
}

func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	n, err := c.Read(make([]byte, 1))
	var nerr net.Error
	if n > 0 || err == nil || errors.As(err, &nerr) && nerr.Timeout() {
		t.Fatalf("expected closed connection, got n=%d, err=%v", n, err)
	}
}

func expectWaiting(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	n, err := c.Read(make([]byte, 1))
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	var nerr net.Error
	if n != 0 || !errors.As(err, &nerr) || !nerr.Timeout() {
		t.Fatalf("expected pending selection: %d, %v", n, err)
	}
}

func finishExchange(t *testing.T, c net.Conn, suffix, want string) {
	t.Helper()
	if suffix != "" {
		send(t, c, suffix)
	}
	if err := closeWrite(c); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != want {
		t.Fatalf("got %q, want %q, error %v", got, want, err)
	}
	c.Close()
}

func TestEngineFirstBytesAndHalfClose(t *testing.T) {
	a := tcpReply(t, "127.0.0.1:0", "A")
	b := tcpReply(t, "127.0.0.1:0", "B")
	u := tcpReply(t, "127.0.0.1:0", "U")
	z := tcpReply(t, "127.0.0.1:0", "Z")
	e := Engine{Listener: Listener{WaitMS: 300, Unknown: target(u), Empty: target(z), Rules: []Rule{
		{Action: "forward", Feature: "long", Target: target(a)},
		{Action: "forward", Feature: "short", Target: target(b)},
		{Action: "forward", Feature: "socks5", Target: target(a)},
		{Action: "forward", Feature: "off", Target: target(a)},
		{Action: "forward", Feature: "http", Disabled: true, Target: target(a)},
	}}, Features: map[string]Feature{
		"long":   {Kind: "hex", Value: "41424344"},
		"short":  {Kind: "text", Value: "AB"},
		"socks5": {Kind: "socks5"},
		"off":    {Kind: "text", Value: "FOO", Disabled: true},
		"http":   {Kind: "http"},
	}}
	g := gateway(t, e)
	for _, s := range []struct{ first, last, want string }{
		{"AB", "CDhello", "A"},
		{"ABC", "Z", "B"},
		{"\x05", "\x02\x01\x00", "A"},
		{"\x05\x02\x00", "\x02\xff\x00", "A"},
		{"", "FOO", "U"},
		{"", "GET / HTTP/1.1\r\n\r\n", "U"},
		{"", "\x00\xff", "U"},
	} {
		c := g.dial(t)
		if s.first != "" {
			send(t, c, s.first)
			expectWaiting(t, c)
		}
		finishExchange(t, c, s.last, s.want+s.first+s.last)
	}
	c := g.dial(t)
	expectWaiting(t, c)
	expect(t, c, "Z")
	finishExchange(t, c, "reply", "reply")
	c = g.dial(t)
	send(t, c, "AB")
	expectClosed(t, c)
	c = g.dial(t)
	send(t, c, "\x05\x00")
	expectClosed(t, c)
	c = g.dial(t)
	c.CloseWrite()
	expectClosed(t, c)
	if a.hits.Load() != 3 || b.hits.Load() != 1 || u.hits.Load() != 3 || z.hits.Load() != 1 {
		t.Fatalf("unexpected upstream counts A=%d B=%d unknown=%d empty=%d", a.hits.Load(), b.hits.Load(), u.hits.Load(), z.hits.Load())
	}
	e.Listener.Empty = nil
	c = gateway(t, e).dial(t)
	expectWaiting(t, c)
	expect(t, c, "U")
	finishExchange(t, c, "fallback", "fallback")
}

// Both endpoints are local to the test so it can coordinate FIN, the peer's
// response cadence and the time at which relay actually releases the socket.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client := (&testPeer{address: l.Addr().String()}).dial(t)
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	server.SetDeadline(time.Now().Add(4 * time.Second))
	return client, server.(*net.TCPConn)
}

func TestRelayHalfCloseIdleTimeout(t *testing.T) {
	const idle = 300 * time.Millisecond
	for _, name := range []string{"tcp", "tls", "silent", "blocked writer"} {
		t.Run(name, func(t *testing.T) {
			client, a := tcpPair(t)
			b, peer := tcpPair(t)
			var source, upstream net.Conn = b, peer
			if name == "tls" {
				cert := selfSigned(t, x509.ExtKeyUsageServerAuth, "upstream.test")
				source = tls.Client(b, &tls.Config{RootCAs: trustOnly(cert), ServerName: "upstream.test"})
				upstream = tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{cert}})
			}
			if name == "blocked writer" {
				if err := a.SetWriteBuffer(4096); err != nil {
					t.Fatal(err)
				}
				if err := client.SetReadBuffer(4096); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer a.Close()
				defer b.Close()
				relay(a, source, idle, nil)
			}()
			t.Cleanup(func() { a.Close(); b.Close(); <-done })
			// Exchange data before FIN, including the upstream TLS handshake.
			send(t, client, "request")
			expect(t, upstream, "request")
			send(t, upstream, "start")
			expect(t, client, "start")
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := upstream.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("upstream did not receive FIN: %v", err)
			}
			switch name {
			case "silent":
				expectWaiting(t, client)
			case "blocked writer":
				// The client stops reading after FIN. Neither a blocked
				// write nor a connected upstream should hold relay forever.
				sent := make(chan struct{})
				go func() {
					defer close(sent)
					upstream.Write(make([]byte, 8<<20))
				}()
				t.Cleanup(func() { peer.Close(); <-sent })
			default:
				// Each gap is short, but the whole response spans two idle
				// periods. A fixed cutoff would truncate it after three bytes.
				for range 6 {
					time.Sleep(idle / 3)
					send(t, upstream, "x")
					expect(t, client, "x")
				}
				if err := closeWrite(upstream); err != nil {
					t.Fatal(err)
				}
				if _, err := client.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("expected graceful response FIN, got %v", err)
				}
			}
			select {
			case <-done:
			case <-time.After(5 * idle):
				t.Fatal("half-closed relay did not exit")
			}
			if name == "silent" {
				expectClosed(t, client)
			}
		})
	}
}

func TestEngineCancelDuringHalfClose(t *testing.T) {
	received := make(chan error, 1)
	up := listenPeer(t, "127.0.0.1:0", func(ctx context.Context, c net.Conn) {
		defer c.Close()
		_, err := c.Read(make([]byte, 1))
		received <- err
		<-ctx.Done()
	})
	client, server := tcpPair(t)
	engine := Engine{Listener: Listener{Direct: target(up)}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); engine.Serve(ctx, server) }()
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-received:
		if err != io.EOF {
			t.Fatalf("upstream did not receive FIN: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive FIN")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation waited for the 30-second idle timeout")
	}
	expectClosed(t, client)
}

func TestEngineIPv6DirectServerFirst(t *testing.T) {
	up := tcpReply(t, "[::1]:0", "hello from IPv6")
	e := Engine{Listener: Listener{Direct: target(up), WaitMS: 60000}}
	g := listenPeer(t, "[::1]:0", e.Serve)
	c := g.dial(t)
	expect(t, c, "hello from IPv6")
	// Opaque TLS-like bytes remain untouched on a direct listener.
	finishExchange(t, c, "\x16\x03\x03payload", "\x16\x03\x03payload")
}

func TestEngineRefusesLocalLoopsBeforeDial(t *testing.T) {
	e := Engine{Listener: Listener{WaitMS: 3000}}
	// Obtain the address before configuring the direct route.
	ready := make(chan struct{})
	g := listenPeer(t, "127.0.0.1:0", func(ctx context.Context, c net.Conn) {
		<-ready
		e.Serve(ctx, c)
	})
	e.Listener.Direct = target(g)
	close(ready)
	expectClosed(t, g.dial(t))
	if g.hits.Load() != 1 {
		t.Fatalf("self-dialled %d times", g.hits.Load()-1)
	}
	up := tcpReply(t, "127.0.0.1:0", "unexpected")
	next := Engine{Listener: Listener{Direct: target(up)}, IsLoop: func(addr net.Addr) bool { return addr.String() == up.address }}
	expectClosed(t, gateway(t, next).dial(t))
	if up.hits.Load() != 0 {
		t.Fatal("dialed another local gateway listener")
	}
}

const proxyHeader = "PROXY TCP4 192.0.2.19 198.51.100.61 3821 443\r\n"
const proxySignature = "\r\n\r\n\x00\r\nQUIT\n"

func proxyBinary(src, dst string) string {
	b := []byte(proxySignature + "\x21")
	from, to := net.ParseIP(src), net.ParseIP(dst)
	if from.To4() != nil {
		b = append(b, 0x11, 0, 12)
		from, to = from.To4(), to.To4()
	} else {
		b = append(b, 0x21, 0, 36)
	}
	b = append(b, from...)
	b = append(b, to...)
	b = binary.BigEndian.AppendUint16(b, 3821)
	b = binary.BigEndian.AppendUint16(b, 443)
	return string(b)
}

func TestEngineProxyHeaders(t *testing.T) {
	up := tcpReply(t, "127.0.0.1:0", "")
	v2 := proxyBinary("192.0.2.19", "198.51.100.61")
	v2ext := v2[:15] + "\x10" + v2[16:] + "\x01\x00\x01x"
	v6 := proxyBinary("2001:db8::1", "2001:db8::2")
	for _, test := range []struct{ in, out, header, want string }{
		{"v1", "v2", proxyHeader, v2},
		{"v2", "v1", v2ext, proxyHeader},
		{"auto", "v2", v2, v2},
		{"auto", "v1", proxyHeader, proxyHeader},
		{"auto", "v1", v6, "PROXY TCP6 2001:db8::1 2001:db8::2 3821 443\r\n"},
		{"auto", "v2", "PROXY TCP6 2001:db8::1 2001:db8::2 3821 443\r\n", v6},
		{"auto", "", "PROXY UNKNOWN\r\n", ""},
		{"v2", "", proxySignature + "\x20\x00\x00\x02xx", ""},
	} {
		e := Engine{Listener: Listener{
			Proxy: test.in, Trusted: []string{"127.0.0.0/8"}, WaitMS: 1000,
			Rules: []Rule{{Action: "forward", Feature: "http", Target: &Target{Address: up.address, Proxy: test.out}}},
		}, Features: map[string]Feature{"http": {Kind: "http"}}}
		c := gateway(t, e).dial(t)
		send(t, c, test.header[:2])
		expectWaiting(t, c)
		const body = "GET / HTTP/1.1\r\nHost: site.test\r\n\r\n"
		finishExchange(t, c, test.header[2:]+body, test.want+body)
	}
	direct := Engine{Listener: Listener{Direct: target(up), Proxy: "auto", Trusted: []string{"192.0.2.0/24"}}}
	finishExchange(t, gateway(t, direct).dial(t), "opaque", "opaque")
	direct.Listener.Trusted = []string{"127.0.0.1"}
	g := gateway(t, direct)
	before := up.hits.Load()
	for _, bad := range []string{"bad", "PROXY TCP4 ::1 ::1 1 2\r\n", proxySignature + "\x22\x11\x00\x00", "PROXY TCP4 192.0.2.3 198.51.100.2 65536 443\r\n"} {
		c := g.dial(t)
		send(t, c, bad)
		expectClosed(t, c)
	}
	if up.hits.Load() != before {
		t.Fatal("malformed PROXY header reached direct upstream")
	}
}

func TestEngineEmptyAfterProxy(t *testing.T) {
	empty := tcpReply(t, "127.0.0.1:0", "welcome")
	unknown := tcpReply(t, "127.0.0.1:0", "wrong")
	g := gateway(t, Engine{Listener: Listener{Proxy: "auto", Trusted: []string{"127.0.0.1"}, WaitMS: 250, Empty: target(empty), Unknown: target(unknown)}})
	c := g.dial(t)
	send(t, c, proxyHeader)
	expectWaiting(t, c)
	expect(t, c, "welcome")
	finishExchange(t, c, "echo", "echo")
	c = g.dial(t)
	finishExchange(t, c, proxyHeader+"\x01", "wrong\x01")
	if empty.hits.Load() != 1 || unknown.hits.Load() != 1 {
		t.Fatal("empty and unknown fallbacks overlapped")
	}
}

// Verify every partial prefix is held until the next byte becomes decisive.
func TestFeatureReaderBoundary(t *testing.T) {
	for _, kind := range []string{"hex", "text", "http", "socks5"} {
		feature := Feature{Kind: kind}
		var payload string
		switch kind {
		case "hex":
			payload = "abcd"
			feature.Value = fmt.Sprintf("%x", payload)
		case "text":
			payload = "abcd"
			feature.Value = payload
		case "http":
			payload = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		case "socks5":
			payload = "\x05\x02\x00\x01"
		}
		for n := 0; n <= len(payload); n++ {
			r := bufio.NewReader(bytes.NewBufferString(payload[:n]))
			ok, err := matchFeature(r, feature, nil)
			if n == len(payload) {
				if !ok || err != nil {
					t.Fatalf("%s failed full prefix", kind)
				}
			} else if ok || !errors.Is(err, io.EOF) {
				t.Fatalf("%s accepted partial prefix n=%d (%v, %v)", kind, n, ok, err)
			}
			if r.Buffered() != n {
				t.Fatal("matcher consumed the prefix")
			}
		}
	}
}
