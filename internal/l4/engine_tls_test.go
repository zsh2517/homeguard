package l4

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func selfSigned(t *testing.T, usage x509.ExtKeyUsage, names ...string) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: names, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

func trustOnly(cert tls.Certificate) *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	return roots
}

// A client which fragments the first handshake across TLS records and splits
// the record header itself across writes.
type splitHello struct {
	net.Conn
	sent bool
}

func (c *splitHello) Write(p []byte) (int, error) {
	if c.sent || len(p) < 12 || p[0] != 22 {
		return c.Conn.Write(p)
	}
	c.sent = true
	end := 5 + int(binary.BigEndian.Uint16(p[3:5]))
	if end > len(p) || end < 12 {
		return 0, errors.New("bad first record")
	}
	for _, part := range [][]byte{p[5:7], p[7:10], p[10:end]} {
		header := binary.BigEndian.AppendUint16([]byte{22, p[1], p[2]}, uint16(len(part)))
		for _, chunk := range [][]byte{header[:2], header[2:], part} {
			if _, err := c.Conn.Write(chunk); err != nil {
				return 0, err
			}
		}
	}
	if end < len(p) {
		if _, err := c.Conn.Write(p[end:]); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func connectTLS(t *testing.T, g *testPeer, cert tls.Certificate, sni string, protos ...string) *tls.Conn {
	t.Helper()
	raw := g.dial(t)
	c := tls.Client(&splitHello{Conn: raw}, &tls.Config{ServerName: sni, RootCAs: trustOnly(cert), NextProtos: protos})
	if err := c.Handshake(); err != nil {
		t.Fatalf("TLS handshake to %q failed: %v", sni, err)
	}
	return c
}

func tlsRejected(t *testing.T, g *testPeer, cert tls.Certificate, sni string, alpn string) {
	t.Helper()
	raw := g.dial(t)
	c := tls.Client(raw, &tls.Config{ServerName: sni, RootCAs: trustOnly(cert), NextProtos: []string{alpn}})
	err := c.Handshake()
	var nerr net.Error
	if err == nil || errors.As(err, &nerr) && nerr.Timeout() {
		t.Fatalf("expected terminal handshake failure for %s, got %v", sni, err)
	}
	raw.Close()
}

func tlsReply(t *testing.T, cert tls.Certificate, tag string) *testPeer {
	t.Helper()
	return listenPeer(t, "127.0.0.1:0", func(_ context.Context, c net.Conn) {
		defer c.Close()
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"mqtt", "http/1.1", "h2"}})
		if err := s.Handshake(); err != nil {
			return
		}
		state := s.ConnectionState()
		defer s.Close()
		b, err := io.ReadAll(s)
		if err == nil {
			fmt.Fprintf(s, "%s/%s/%s/%s", tag, state.ServerName, state.NegotiatedProtocol, b)
		}
	})
}

// Check an actual HTTP/1.1 request after an original TLS or a decrypted handoff.
func webReply(t *testing.T, c net.Conn, state *tls.ConnectionState) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	req.Body.Close()
	if state == nil || state.ServerName != req.Host {
		t.Errorf("lost TLS context for %q", req.Host)
		return
	}
	body := "web/" + state.ServerName + "/" + state.NegotiatedProtocol
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func expectWeb(t *testing.T, c net.Conn, host, proto string) {
	t.Helper()
	send(t, c, "GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(b) != "web/"+host+"/"+proto || resp.StatusCode != 200 {
		t.Fatalf("invalid HTTP response: %q, %v", b, err)
	}
	c.Close()
}

func TestEngineTLSOrderedRouting(t *testing.T) {
	cert := selfSigned(t, x509.ExtKeyUsageServerAuth, "one.test", "two.test", "other.test", "site.test", "ctrl.test", "*.iot.test")
	a := tlsReply(t, cert, "A")
	b := tlsReply(t, cert, "B")
	unknown := tlsReply(t, cert, "U")
	missing := tlsReply(t, cert, "N")
	raw := tcpReply(t, "127.0.0.1:0", "wrong")
	var webHits atomic.Int32
	web := Rule{Action: "homeguard-https"}
	mqtt := Rule{Action: "forward", SNI: "site.test", ALPN: []string{"mqtt"}, Target: target(b)}
	e := Engine{
		Listener: Listener{
			TLS: []Rule{
				mqtt,
				{Action: "forward", SNI: "ctrl.test", Target: target(a)},
				web,
				{Action: "forward", SNI: "one.test", Target: target(a)},
				{Action: "forward", SNI: "two.test", ALPN: []string{"-"}, Target: target(b)},
				{Action: "forward", SNI: "*.iot.test", Target: target(b)},
				{Action: "forward", ALPN: []string{"custom"}, Target: target(a)},
			},
			WaitMS: 1000, TLSFallback: target(unknown), NoSNI: target(missing), Unknown: target(raw), Empty: target(raw),
		},
		Owns:     func(sni string) bool { return sni == "site.test" || sni == "missing.test" },
		Reserved: func(sni string) bool { return sni == "ctrl.test" },
		Web: func(c net.Conn, state *tls.ConnectionState, https bool) {
			defer c.Close()
			webHits.Add(1)
			if !https || state != nil {
				t.Error("expected passthrough to local HTTPS server")
				return
			}
			s := tls.Server(c, &tls.Config{NextProtos: []string{"http/1.1", "h2"}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello.ServerName == "missing.test" || hello.ServerName == "" {
					return nil, errors.New("no grant")
				}
				return &cert, nil
			}})
			if s.Handshake() != nil {
				return
			}
			st := s.ConnectionState()
			webReply(t, s, &st)
		},
	}
	g := gateway(t, e)
	for _, tt := range []struct {
		name, tag, proto string
		offer            []string
	}{
		{"site.test", "B", "mqtt", []string{"h2", "mqtt"}},
		{"one.test", "A", "mqtt", []string{"mqtt"}},
		{"two.test", "B", "", nil},
		{"two.test", "U", "http/1.1", []string{"http/1.1"}},
		{"beta.iot.test", "B", "mqtt", []string{"mqtt"}},
		{"other.test", "U", "mqtt", []string{"mqtt"}},
		{"other.test", "A", "mqtt", []string{"custom", "mqtt"}},
		{"127.0.0.1", "N", "", nil},
	} {
		c := connectTLS(t, g, cert, tt.name, tt.offer...)
		sni := tt.name
		if sni == "127.0.0.1" {
			sni = ""
		}
		finishExchange(t, c, "payload", tt.tag+"/"+sni+"/"+tt.proto+"/payload")
	}
	expectWeb(t, connectTLS(t, g, cert, "site.test", "http/1.1"), "site.test", "http/1.1")
	expectWeb(t, connectTLS(t, g, cert, "ctrl.test", "http/1.1"), "ctrl.test", "http/1.1")
	tlsRejected(t, g, cert, "missing.test", "http/1.1")
	// A fresh immutable snapshot can swap the order without editing the rules.
	e.Listener.TLS = []Rule{web, mqtt}
	e.Listener.NoSNI = nil
	g2 := gateway(t, e)
	tlsRejected(t, g2, cert, "site.test", "mqtt")
	tlsRejected(t, g2, cert, "127.0.0.1", "http/1.1")
	// No-SNI is also an explicit matching condition.
	e.Listener.TLS = []Rule{{Action: "forward", SNI: "-", Target: target(a)}}
	g3 := gateway(t, e)
	finishExchange(t, connectTLS(t, g3, cert, "127.0.0.1"), "ok", "A///ok")
	tlsRejected(t, g3, cert, "ctrl.test", "http/1.1")
	if a.hits.Load() != 3 || b.hits.Load() != 3 || unknown.hits.Load() != 2 || missing.hits.Load() != 1 || webHits.Load() != 5 || raw.hits.Load() != 0 {
		t.Fatalf("wrong routing A=%d B=%d unknown=%d noSNI=%d Web=%d raw=%d", a.hits.Load(), b.hits.Load(), unknown.hits.Load(), missing.hits.Load(), webHits.Load(), raw.hits.Load())
	}
}

func TestEngineRejectsMalformedTLS(t *testing.T) {
	trap := tcpReply(t, "127.0.0.1:0", "unexpected")
	fallback := target(trap)
	g := gateway(t, Engine{Listener: Listener{
		WaitMS: 250, Unknown: fallback, Empty: fallback, NoSNI: fallback, TLSFallback: fallback,
		TLS: []Rule{{Action: "forward", Target: fallback}},
	}})
	for _, p := range []string{"\x16", "\x16\x03\x01\x00\x42partial", "\x16\x03\x01\x00\x04\x02\x00\x00\x00", "\x16\x03\x01\xff\xff"} {
		c := g.dial(t)
		send(t, c, p)
		expectClosed(t, c)
	}
	if trap.hits.Load() != 0 {
		t.Fatal("a malformed ClientHello reached a fallback")
	}
}

func TestEngineDecryptOnce(t *testing.T) {
	cert := selfSigned(t, x509.ExtKeyUsageServerAuth, "mix.test")
	mqtt := tcpReply(t, "127.0.0.1:0", "M")
	empty := tcpReply(t, "127.0.0.1:0", "E")
	unknown := tcpReply(t, "127.0.0.1:0", "U")
	raw := tcpReply(t, "127.0.0.1:0", "wrong")
	terminate := Rule{Action: "terminate", Certificate: "server", Negotiate: []string{"mqtt", "http/1.1", "h2"},
		Inner: []Rule{
			{Action: "homeguard-http"},
			{Action: "forward", ALPN: []string{"mqtt"}, Target: target(mqtt)},
			{Action: "forward", ALPN: []string{"-"}, Feature: "mqtt", Target: target(mqtt)},
		}, Empty: target(empty), Unknown: target(unknown),
	}
	e := Engine{Listener: Listener{TLS: []Rule{terminate}, WaitMS: 350, TLSFallback: target(raw), Unknown: target(raw), Empty: target(raw)},
		Features:     map[string]Feature{"mqtt": {Kind: "hex", Value: "1001"}},
		Certificates: map[string]tls.Certificate{"server": cert},
		Web: func(c net.Conn, state *tls.ConnectionState, https bool) {
			if https || state == nil {
				t.Error("unexpected second TLS handshake")
				c.Close()
				return
			}
			branch, ok := c.(*Decrypted)
			if !ok || branch.Certificate != "server" || branch.State.ServerName != "mix.test" {
				t.Error("lost decrypted identity")
				c.Close()
				return
			}
			if state.NegotiatedProtocol == "h2" {
				if _, ok := branch.Conn.(*tls.Conn); !ok {
					t.Error("HTTP/2 handoff lost *tls.Conn")
				}
				io.WriteString(c, "h2")
				c.Close()
				return
			}
			webReply(t, c, state)
		},
	}
	g := gateway(t, e)
	expectWeb(t, connectTLS(t, g, cert, "mix.test", "http/1.1"), "mix.test", "http/1.1")
	expectWeb(t, connectTLS(t, g, cert, "mix.test"), "mix.test", "")
	c := connectTLS(t, g, cert, "mix.test", "h2")
	expect(t, c, "h2")
	c.Close()
	// h2 appears in the offered list but only the selected value is relevant now.
	c = connectTLS(t, g, cert, "mix.test", "h2", "mqtt")
	expect(t, c, "M")
	finishExchange(t, c, "data", "data")
	c = connectTLS(t, g, cert, "mix.test")
	send(t, c, "\x10")
	expectWaiting(t, c)
	finishExchange(t, c, "\x01\x00", "M\x10\x01\x00")
	c = connectTLS(t, g, cert, "mix.test")
	finishExchange(t, c, "\x16nested", "U\x16nested")
	c = connectTLS(t, g, cert, "mix.test")
	expectWaiting(t, c)
	expect(t, c, "E")
	finishExchange(t, c, "server-first", "server-first")
	e.Certificates = nil
	tlsRejected(t, gateway(t, e), cert, "mix.test", "mqtt")
	if raw.hits.Load() != 0 || mqtt.hits.Load() != 2 || empty.hits.Load() != 1 || unknown.hits.Load() != 1 {
		t.Fatalf("wrong post-TLS routes %d %d %d %d", raw.hits.Load(), mqtt.hits.Load(), empty.hits.Load(), unknown.hits.Load())
	}
}

func TestEngineAbsentALPNServerFirst(t *testing.T) {
	cert := selfSigned(t, x509.ExtKeyUsageServerAuth, "mix.test")
	banner := tcpReply(t, "127.0.0.1:0", "welcome")
	trap := tcpReply(t, "127.0.0.1:0", "wrong")
	branch := Rule{Action: "terminate", Certificate: "server", Negotiate: []string{"mqtt"},
		Inner: []Rule{
			{Action: "forward", ALPN: []string{"mqtt"}, Target: target(trap)},
			{Action: "forward", ALPN: []string{"-"}, Target: target(banner)},
			{Action: "homeguard-http"},
		}, Empty: target(trap), Unknown: target(trap),
	}
	e := Engine{
		Listener:     Listener{TLS: []Rule{branch}, WaitMS: 500},
		Certificates: map[string]tls.Certificate{"server": cert},
	}
	// No ALPN was negotiated. The first applicable rule has all the
	// information it needs even if neither side has sent application data.
	c := connectTLS(t, gateway(t, e), cert, "mix.test")
	expect(t, c, "welcome")
	finishExchange(t, c, "client reply", "client reply")
	if banner.hits.Load() != 1 || trap.hits.Load() != 0 {
		t.Fatal("missing ALPN was mistaken for an empty application stream")
	}
}

func TestEngineUpstreamTLSAndClientIdentity(t *testing.T) {
	private := selfSigned(t, x509.ExtKeyUsageServerAuth, "private.test")
	inbound := selfSigned(t, x509.ExtKeyUsageServerAuth, "device.test")
	identity := selfSigned(t, x509.ExtKeyUsageClientAuth, "client.test")
	wrong := selfSigned(t, x509.ExtKeyUsageClientAuth, "other-client.test")
	var accepted atomic.Int32
	peer := listenPeer(t, "127.0.0.1:0", func(_ context.Context, c net.Conn) {
		defer c.Close()
		hdr := make([]byte, len(proxyHeader))
		if _, err := io.ReadFull(c, hdr); err != nil || string(hdr) != proxyHeader {
			t.Errorf("expected exactly one PROXY header before upstream TLS, got %q (%v)", hdr, err)
			return
		}
		s := tls.Server(c, &tls.Config{
			Certificates: []tls.Certificate{private},
			ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: trustOnly(identity),
			NextProtos: []string{"custom"},
		})
		if s.Handshake() != nil {
			return
		}
		defer s.Close()
		state := s.ConnectionState()
		if state.ServerName != "private.test" || state.NegotiatedProtocol != "custom" || len(state.VerifiedChains) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, identity.Leaf.Raw) {
			t.Error("outbound TLS options lost or mixed with downstream")
			return
		}
		accepted.Add(1)
		data, err := io.ReadAll(s)
		if err == nil {
			s.Write(data)
		}
	})
	unused := tcpReply(t, "127.0.0.1:0", "unexpected")
	upstream := Target{Address: peer.address, Proxy: "v1", TLS: true, ServerName: "private.test", ALPN: []string{"custom"}, ClientCert: "id", Trust: "private"}
	engine := Engine{Listener: Listener{Proxy: "auto", Trusted: []string{"127.0.0.1"}},
		Certificates: map[string]tls.Certificate{"id": identity, "bad": wrong, "in": inbound},
		Trust:        map[string]*x509.CertPool{"private": trustOnly(private), "other": trustOnly(inbound)},
	}
	for _, test := range []struct {
		name      string
		configure func(*Target)
		pass      bool
	}{
		{"explicit trust", func(*Target) {}, true},
		{"wrong root", func(t *Target) { t.Trust = "other" }, false},
		{"bad client", func(t *Target) { t.ClientCert = "bad" }, false},
		{"missing client", func(t *Target) { t.ClientCert = "" }, false},
		{"skip only here", func(t *Target) { t.Trust = "other"; t.Insecure = true }, true},
		{"still verify", func(t *Target) { t.Trust = "other" }, false},
		{"no such root", func(t *Target) { t.Trust = "missing" }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dest := upstream
			test.configure(&dest)
			current := engine
			current.Listener.Direct = &dest
			c := gateway(t, current).dial(t)
			send(t, c, proxyHeader+"payload")
			c.CloseWrite()
			if test.pass {
				expect(t, c, "payload")
			}
			expectClosed(t, c)
		})
	}
	current := engine
	current.Listener.TLS = []Rule{
		{Action: "terminate", Certificate: "in", Negotiate: []string{"mqtt"}, Target: &upstream},
		{Action: "forward", Target: target(unused)},
	}
	current.Listener.TLSFallback = target(unused)
	g := gateway(t, current)
	raw := g.dial(t)
	send(t, raw, proxyHeader)
	c := tls.Client(raw, &tls.Config{ServerName: "device.test", RootCAs: trustOnly(inbound), NextProtos: []string{"mqtt"}})
	if err := c.Handshake(); err != nil || c.ConnectionState().NegotiatedProtocol != "mqtt" {
		t.Fatalf("downstream handshake: %v", err)
	}
	finishExchange(t, c, "both encrypted", "both encrypted")
	// Fixed post-TLS plaintext forwarding does not wait for a client greeting.
	plain := tcpReply(t, "127.0.0.1:0", "welcome")
	engine.Listener = Listener{TLS: []Rule{{Action: "terminate", Certificate: "in", Target: target(plain)}}}
	c = connectTLS(t, gateway(t, engine), inbound, "device.test")
	expect(t, c, "welcome")
	finishExchange(t, c, "app", "app")
	if accepted.Load() != 3 || unused.hits.Load() != 0 || peer.hits.Load() != 7 {
		t.Fatalf("mTLS accepted=%d fallback=%d attempted=%d", accepted.Load(), unused.hits.Load(), peer.hits.Load())
	}
}

func TestEngineSharedControlKeepsHTTPAndH2C(t *testing.T) {
	other := tcpReply(t, "127.0.0.1:0", "other")
	e := Engine{SharedControl: true, Listener: Listener{Rules: []Rule{
		{Action: "forward", Feature: "g", Target: target(other)},
		{Action: "forward", Feature: "p", Target: target(other)},
		{Action: "homeguard-http"},
	}, Proxy: "auto", Trusted: []string{"127.0.0.1"}},
		Features: map[string]Feature{"g": {Kind: "text", Value: "G"}, "p": {Kind: "text", Value: "P"}},
		Web: func(c net.Conn, state *tls.ConnectionState, https bool) {
			defer c.Close()
			if https || state != nil || c.RemoteAddr().String() != "192.0.2.19:3821" {
				t.Error("invalid plain HTTP handoff")
			}
			b, _ := io.ReadAll(c)
			io.WriteString(c, "web"+string(b))
		},
	}
	g := gateway(t, e)
	for _, p := range []string{"GET / HTTP/1.1\r\nHost: ctrl.test\r\n\r\n", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"} {
		c := g.dial(t)
		send(t, c, proxyHeader+p[:1])
		expectWaiting(t, c)
		finishExchange(t, c, p[1:], "web"+p)
	}
	finishExchange(t, g.dial(t), proxyHeader+"PACKET", "otherPACKET")
	// Direct node RPC has no preamble, even if the peer address is also
	// in the trusted PROXY range. It must retain its true source address.
	e.Web = func(c net.Conn, state *tls.ConnectionState, https bool) {
		defer c.Close()
		if state != nil || https || !c.RemoteAddr().(*net.TCPAddr).IP.IsLoopback() {
			t.Error("lost direct gRPC peer")
		}
		b, _ := io.ReadAll(c)
		c.Write(b)
	}
	e.Listener.Proxy = "v2"
	grpc := gateway(t, e)
	direct := grpc.dial(t)
	send(t, direct, "PR")
	expectWaiting(t, direct)
	finishExchange(t, direct, h2Preface[2:], h2Preface)
	malformed := grpc.dial(t)
	send(t, malformed, "PRI nonsense")
	expectClosed(t, malformed)
	if other.hits.Load() != 1 {
		t.Fatal("shared HTTP control path was intercepted")
	}
}

func TestEngineRulePredicates(t *testing.T) {
	if !matchesSNI("*.IoT.test.", "node.iot.test") || matchesSNI("*.iot.test", "deep.node.iot.test") || matchesSNI("*.iot.test", "iot.test") || !matchesSNI("-", "") {
		t.Fatal("incorrect wildcard or absent SNI matching")
	}
	if matchesALPN([]string{"MQTT"}, []string{"mqtt"}) || !matchesALPN([]string{"mqtt"}, []string{"h2", "mqtt"}) || !matchesALPN([]string{"-"}, nil) {
		t.Fatal("incorrect ALPN matching")
	}
	if ok, err := matchFeature(bufio.NewReader(strings.NewReader("GET ")), Feature{Kind: "http"}, []string{"mqtt"}); err != nil || ok {
		t.Fatal("HTTP claimed a different negotiated ALPN")
	}
}
