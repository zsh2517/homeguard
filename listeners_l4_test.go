package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"homelab-gateway/internal/clientip"
	"homelab-gateway/internal/identity"
	"homelab-gateway/internal/l4"
	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
)

// Only the controller's backing store is replaced. The test runs an actual
// SELF gRPC stream, HTTP server, node-side policy checks and reverse proxy.
type l4DirectoryFixture struct {
	mu       sync.Mutex
	plan     store.L4Snapshot
	site     store.Site
	builtin  store.NodeCertificate
	fallback store.NodeFallback
	reported *l4.Policy
	applied  int64
	issue    string
}

func (*l4DirectoryFixture) NodeByToken(_ context.Context, token string) (store.GatewayNode, error) {
	if token != "l4-test-token" {
		return store.GatewayNode{}, sql.ErrNoRows
	}
	return store.GatewayNode{ID: 1}, nil
}
func (d *l4DirectoryFixture) NodeSites(context.Context, int64) ([]store.Site, error) {
	return []store.Site{d.site}, nil
}
func (d *l4DirectoryFixture) SiteByDomain(context.Context, string) (store.Site, error) {
	return d.site, nil
}
func (d *l4DirectoryFixture) SiteForEdit(context.Context, int64) (store.Site, error) {
	return d.site, nil
}
func (d *l4DirectoryFixture) NodeFallback(context.Context, int64) (store.NodeFallback, error) {
	return d.fallback, nil
}
func (*l4DirectoryFixture) TouchNode(context.Context, int64) error { return nil }
func (d *l4DirectoryFixture) ReportNodeConfig(_ context.Context, _ int64, r store.NodeReport, _ [32]byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reported = r.L4
	return nil
}
func (*l4DirectoryFixture) DataPlaneIdentityHeaderKey(context.Context, store.Site) (string, error) {
	return "", nil
}
func (*l4DirectoryFixture) ProxySettings() clientip.Policy                      { return clientip.Policy{Mode: "direct"} }
func (*l4DirectoryFixture) ForcedSites(context.Context, int64) ([]int64, error) { return nil, nil }
func (d *l4DirectoryFixture) NodeCertificates(context.Context, int64) ([]store.NodeCertificate, error) {
	c := d.builtin
	c.Key = bytes.Clone(c.Key)
	return []store.NodeCertificate{c}, nil
}
func (d *l4DirectoryFixture) NodeL4(context.Context, int64, l4.Policy) (*store.L4Snapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	snap := d.plan
	snap.Materials = make(map[string]store.NodeCertificate)
	for id, c := range d.plan.Materials {
		c.Key = bytes.Clone(c.Key)
		snap.Materials[id] = c
	}
	return &snap, nil
}
func (d *l4DirectoryFixture) AckL4(_ context.Context, _ int64, revision int64, issue string, _ [32]byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.applied, d.issue = revision, issue
	return nil
}

func l4WebCert(t *testing.T, pool *x509.CertPool, id int64) store.NodeCertificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(id), Subject: pkix.Name{CommonName: "site.test"},
		DNSNames: []string{"site.test", "alias.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if !pool.AppendCertsFromPEM(chain) {
		t.Fatal("could not install test root")
	}
	return store.NodeCertificate{ID: id, Hosts: template.DNSNames, Chain: chain, Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})}
}

func l4TestListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// Use a persistent HTTP/1.1 connection purely as a framed byte stream. The
// direct route must leave even the normally rewritten forwarding headers alone.
func l4OpaqueStream(t *testing.T, addr string) func(string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	reader := bufio.NewReader(c)
	return func(want string) {
		t.Helper()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := io.WriteString(c, "GET /opaque HTTP/1.1\r\nHost: opaque.test\r\nX-Forwarded-Proto: original\r\nX-Forwarded-For: untouched\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || string(data) != want {
			t.Fatalf("raw tunnel returned %q, expected %q: %v", data, want, err)
		}
	}
}

type l4WebProbe struct {
	address string
	tr      *http.Transport
	dials   atomic.Int32
	scheme  string
	major   int
	serial  int64
}

func l4HTTPProbe(t *testing.T, address, scheme string, major int, serial int64, roots *x509.CertPool) *l4WebProbe {
	t.Helper()
	p := &l4WebProbe{address: address, scheme: scheme, major: major, serial: serial}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(major == 1)
	protocols.SetHTTP2(major == 2)
	p.tr = &http.Transport{Protocols: protocols, TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		p.dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}}
	t.Cleanup(p.tr.CloseIdleConnections)
	return p
}
func (p *l4WebProbe) get(t *testing.T, host, path string, code int) (string, http.Header) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", p.scheme+"://site.test"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("X-Forwarded-For", "198.51.100.201")
	resp, err := p.tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("%s HTTP/%d %s%s: %v", p.address, p.major, host, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != code || resp.ProtoMajor != p.major {
		t.Fatalf("request for %s%s on %s returned %s %s, wanted HTTP/%d %d: %v", host, path, p.address, resp.Proto, resp.Status, p.major, code, err)
	}
	if p.scheme == "https" && (resp.TLS == nil || resp.TLS.PeerCertificates[0].SerialNumber.Int64() != p.serial) {
		t.Fatalf("wrong TLS rule selected on %s, expected certificate %d", p.address, p.serial)
	}
	return string(data), resp.Header
}

func (d *l4DirectoryFixture) start(t *testing.T, policy l4.Policy, ls boundListeners) (*l4Manager, *nodelink.Server, *nodelink.Client) {
	t.Helper()
	hub := nodelink.NewServer(d, func(context.Context) (json.RawMessage, error) { return json.RawMessage("1"), nil }, nil)
	hub.ConfigureCertificates(d)
	client, err := nodelink.NewSelfClient(ls[0], "l4-test-token")
	if err != nil {
		t.Fatal(err)
	}
	admission := identity.NewNodeAdmission(client)
	data := newDataPlane(client.SiteByDomain, admission.Admit, client.IdentityKey)
	data.handleHTTPS = client.HandleHTTPS
	data.httpFallback = client.HTTPFallback
	handler := client.ClientIPHandler(data)
	ctx, cancel := context.WithCancel(t.Context())
	m := startL4(ctx, policy, client, handler, ls, func(err error) { t.Errorf("L4 manager: %v", err) }, nil)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	mux := http.NewServeMux()
	mux.Handle(nodelink.ServicePrefix, hub.Handler())
	mux.Handle("/", handler)
	server := &http.Server{Protocols: protocols, Handler: mux}
	go server.Serve(ls[0])
	done := make(chan struct{})
	go func() { defer close(done); client.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		hub.Stop()
		server.Close()
		m.close()
		data.verified.CloseIdleConnections()
		data.unverified.CloseIdleConnections()
	})
	ready, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	if err := client.WaitReady(ready); err != nil {
		t.Fatal(err)
	}
	return m, hub, client
}

func TestL4SharedNodeAndWebsiteRoutes(t *testing.T) {
	var visits, misses atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visits.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=999")
		fmt.Fprintf(w, "%s %s", r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-For"))
	}))
	t.Cleanup(origin.Close)
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		misses.Add(1)
		fmt.Fprint(w, r.Host)
	}))
	t.Cleanup(fallback.Close)
	primary, spare, busy := l4TestListener(t), l4TestListener(t), l4TestListener(t)
	addr, extra, collision := primary.Addr().String(), spare.Addr().String(), busy.Addr().String()
	ports := func(l net.Listener) string { return strconv.Itoa(l.Addr().(*net.TCPAddr).Port) }
	policy := l4.Policy{HTTP: addr, Control: addr, MoreHTTP: true, AllowedPorts: ports(spare) + "," + ports(busy)}
	roots := x509.NewCertPool()
	custom := l4WebCert(t, roots, 42)
	d := &l4DirectoryFixture{
		site: store.Site{ID: 1, Domain: "site.test", Enabled: true, NodeIDs: []int64{1}, PublicURL: "https://site.test", Aliases: []string{"https://alias.test"},
			UpstreamURL: origin.URL, Policy: "allowlist", UserAuth: true, PathAllowlist: "^/open$", CachePolicy: &store.CachePolicy{Mode: "no_store"}},
		builtin:  l4WebCert(t, roots, 41),
		fallback: store.NodeFallback{HTTPURL: fallback.URL},
	}
	httpSite := l4.Rule{Action: "homeguard-http"}
	httpsSite := l4.Rule{Action: "homeguard-https"}
	term := l4.Rule{Action: "terminate", SNI: "site.test", Certificate: "42", Negotiate: []string{"h2", "http/1.1"}, Inner: []l4.Rule{httpSite}}
	base := l4.Listener{Kind: "http", Address: addr, Rules: []l4.Rule{httpSite}, TLS: []l4.Rule{term, httpsSite}}
	second := l4.Listener{Kind: "extra", Address: extra, Rules: []l4.Rule{httpSite}, TLS: []l4.Rule{httpsSite}}
	material := map[string]store.NodeCertificate{"server:42": custom}
	d.plan = store.L4Snapshot{Config: l4.Config{Listeners: []l4.Listener{base}}, Materials: material}
	m, hub, client := d.start(t, policy, boundListeners{primary})
	ctx := t.Context()
	syncPlan := func(rev int64, config []l4.Listener, keys map[string]store.NodeCertificate, wantError bool) {
		t.Helper()
		d.mu.Lock()
		d.plan = store.L4Snapshot{Revision: rev, Config: l4.Config{Listeners: config}, Materials: keys}
		d.mu.Unlock()
		if err := hub.NotifyAndWait(ctx); err != nil {
			t.Fatal(err)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.reported == nil || !d.reported.MoreHTTP || d.reported.HTTPS != "" || !d.reported.Secure ||
			d.applied != rev || (d.issue != "") != wantError {
			t.Fatalf("policy %+v, requested revision %d, acked %d, error %q", d.reported, rev, d.applied, d.issue)
		}
	}
	// Keep the spare port reserved until the control stream has connected.
	spare.Close()
	syncPlan(1, []l4.Listener{base, second}, material, false)
	plain := l4HTTPProbe(t, addr, "http", 1, 0, nil)
	// Exercise the original web pipeline under the same node on both ports.
	for _, port := range []string{addr, extra} {
		plain := l4HTTPProbe(t, port, "http", 1, 0, nil)
		if v, _ := plain.get(t, "site.test", "/open", 200); v != "http 127.0.0.1" {
			t.Fatalf("bad forwarded headers: %q", v)
		}
		if v, _ := plain.get(t, "unknown.test", "/miss", 200); v != "unknown.test" {
			t.Fatalf("HTTP fallback changed Host: %q", v)
		}
	}
	var keep []*l4WebProbe
	for _, port := range []string{addr, extra} {
		for _, major := range []int{1, 2} {
			serial := int64(41)
			if port == addr {
				serial = 42
			}
			p := l4HTTPProbe(t, port, "https", major, serial, roots)
			body, h := p.get(t, "site.test", "/open", 200)
			if body != "https 127.0.0.1" || h.Get("Cache-Control") != "private, no-store" {
				t.Fatalf("TLS or cache policy lost %q (%v)", body, h)
			}
			before := visits.Load()
			if _, h := p.get(t, "site.test", "/private", 303); h.Get("Location") == "" {
				t.Fatal("missing login redirect")
			}
			p.get(t, "alias.test", "/open", 421)
			p.get(t, "unknown.test", "/open", 404)
			if visits.Load() != before || misses.Load() != 2 {
				t.Fatal("an unauthorized or decrypted miss was forwarded")
			}
			if n := p.dials.Load(); n != 1 {
				t.Fatalf("expected one persistent HTTP/%d connection, got %d", major, n)
			}
			if port == addr {
				keep = append(keep, p)
			}
		}
	}
	// No ALPN: the dispatcher must replay the first decrypted HTTP request.
	raw, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, ServerName: "site.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	br := bufio.NewReader(raw)
	for _, host := range []string{"site.test", "alias.test"} {
		fmt.Fprintf(raw, "GET /open HTTP/1.1\r\nHost: %s\r\n\r\n", host)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if host == "site.test" && resp.StatusCode != 200 || host == "alias.test" && resp.StatusCode != 421 {
			t.Fatalf("replayed request for %s returned %s", host, resp.Status)
		}
	}
	raw.Close()
	const token = "l4-validation"
	if err := hub.PresentHTTP(ctx, "site.test", token, "proof"); err != nil {
		t.Fatal(err)
	}
	if body, _ := plain.get(t, "site.test", "/.well-known/acme-challenge/"+token, 200); strings.TrimSpace(body) != "proof" {
		t.Fatal("HTTP-01 challenge lost")
	}
	if err := hub.CleanUpHTTP(ctx, "site.test", token); err != nil {
		t.Fatal(err)
	}

	// An occupied extra port is reported as rejected. Reordering the same
	// two TLS rules switches which certificate handles new connections.
	conflict := second
	conflict.Address = collision
	syncPlan(2, []l4.Listener{base, second, conflict}, material, true)
	base.TLS = []l4.Rule{httpsSite, term}
	syncPlan(3, []l4.Listener{base, second}, material, false)
	l4HTTPProbe(t, addr, "https", 2, 41, roots).get(t, "site.test", "/open", 200)
	for _, p := range keep {
		p.get(t, "site.test", "/open", 200)
		if p.dials.Load() != 1 {
			t.Fatal("ordinary reordering disconnected a persistent web connection")
		}
	}
	// Remove the grant entirely. Both HTTP/1.1 and HTTP/2 must re-check
	// authorization on the original connection before each request.
	base.TLS = []l4.Rule{httpsSite}
	syncPlan(4, []l4.Listener{base, second}, nil, false)
	for _, p := range keep {
		p.get(t, "site.test", "/open", 421)
		if p.dials.Load() != 1 {
			t.Fatal("certificate check used a new handshake")
		}
	}
	// Existing tunnels retain the original target. New connections on this
	// same port must observe the next snapshot without a listener restart.
	direct := l4.Listener{Kind: "extra", Address: extra, Direct: &l4.Target{Address: origin.Listener.Addr().String()}}
	syncPlan(5, []l4.Listener{base, direct}, nil, false)
	first := l4OpaqueStream(t, extra)
	first("original untouched")
	direct.Direct = &l4.Target{Address: fallback.Listener.Addr().String()}
	syncPlan(6, []l4.Listener{base, direct}, nil, false)
	next := l4OpaqueStream(t, extra)
	next("opaque.test")
	first("original untouched")
	// Simulate a controller that asks to bind an unapproved port. The node
	// must reject the snapshot, close stale listeners and keep SELF online.
	invalid := second
	invalid.Address = origin.Listener.Addr().String()
	syncPlan(7, []l4.Listener{base, second, invalid}, nil, true)
	m.mu.RLock()
	_, stale := m.sockets[extra]
	_, unauthorized := m.sockets[invalid.Address]
	m.mu.RUnlock()
	if stale || unauthorized || !client.Valid() {
		t.Fatal("revocation left an old listener or disconnected SELF")
	}
	syncPlan(8, []l4.Listener{base}, nil, false)
	first("original untouched")
	plain.get(t, "site.test", "/open", 200)
}

func TestL4NegotiatedProtocolHandoff(t *testing.T) {
	// Use HTTP framing to inspect the exact bytes sent to a raw upstream.
	// An HTTP-looking payload must not override a non-HTTP protocol.
	var rawHits, fallbackHits atomic.Int32
	upstream := func(hits *atomic.Int32) *l4.Target {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "raw:"+r.Header.Get("X-Forwarded-Proto"))
		}))
		server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				hits.Add(1)
			}
		}
		server.Start()
		t.Cleanup(server.Close)
		return &l4.Target{Address: server.Listener.Addr().String()}
	}
	raw, fallback := upstream(&rawHits), upstream(&fallbackHits)
	listener := l4TestListener(t)
	addr := listener.Addr().String()
	roots := x509.NewCertPool()
	branch := l4.Rule{Action: "terminate", SNI: "site.test", Certificate: "72",
		Negotiate: []string{"h2", "http/1.1", "mqtt"}, Unknown: fallback, Empty: fallback,
		Inner: []l4.Rule{
			{Action: "homeguard-http"},
			{Action: "forward", ALPN: []string{"mqtt"}, Target: raw},
		},
	}
	base := l4.Listener{Kind: "http", Address: addr, Rules: []l4.Rule{{Action: "homeguard-http"}},
		TLS: []l4.Rule{branch, {Action: "forward", Target: fallback}}, TLSFallback: fallback, Unknown: fallback,
	}
	d := &l4DirectoryFixture{
		site:    store.Site{ID: 1, Domain: "site.test", Enabled: true, PublicURL: "https://site.test", UpstreamURL: "http://" + fallback.Address, Policy: "public"},
		builtin: l4WebCert(t, roots, 71),
		plan: store.L4Snapshot{Config: l4.Config{Listeners: []l4.Listener{base}},
			Materials: map[string]store.NodeCertificate{"server:72": l4WebCert(t, roots, 72)}},
	}
	_, hub, _ := d.start(t, l4.Policy{HTTP: addr, Control: addr, MoreHTTP: true}, boundListeners{listener})
	if err := hub.NotifyAndWait(t.Context()); err != nil {
		t.Fatal(err)
	}
	dial := func(proto string) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr,
			&tls.Config{RootCAs: roots, ServerName: "site.test", NextProtos: []string{proto}})
	}
	connect := func(proto string) *tls.Conn {
		t.Helper()
		c, err := dial(proto)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(4 * time.Second))
		state := c.ConnectionState()
		if state.NegotiatedProtocol != proto || state.PeerCertificates[0].SerialNumber.Int64() != 72 {
			t.Fatalf("unexpected TLS branch for ALPN %q", proto)
		}
		return c
	}
	const request = "GET / HTTP/1.1\r\nHost: site.test\r\nX-Forwarded-Proto: untouched\r\nConnection: close\r\n\r\n"
	for _, tt := range []struct {
		proto, payload string
		code           int
	}{
		{"h2", request, 400},
		{"http/1.1", "bad request line\r\n\r\n", 400},
		{"mqtt", request, 200},
	} {
		c := connect(tt.proto)
		if _, err := io.WriteString(c, tt.payload); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("ALPN %s: %v", tt.proto, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		c.Close()
		if err != nil || resp.StatusCode != tt.code || tt.proto == "mqtt" && string(body) != "raw:untouched" {
			t.Fatalf("ALPN %s: %s, body %q, error %v", tt.proto, resp.Status, body, err)
		}
	}
	// Also check the reverse mismatch, using a real HTTP/2 connection
	// on top of a TLS stream that explicitly negotiated HTTP/1.1.
	h2, err := new(http2.Transport).NewClientConn(connect("http/1.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	req, err := http.NewRequestWithContext(t.Context(), "GET", "https://site.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h2.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != 400 {
		t.Fatalf("HTTP/2 on a negotiated HTTP/1.1 connection: %s %s", resp.Proto, resp.Status)
	}
	if c, err := dial("unsupported"); err == nil {
		c.Close()
		t.Fatal("ALPN negotiation unexpectedly succeeded")
	} else if !strings.Contains(err.Error(), "no application protocol") {
		t.Fatalf("expected an ALPN alert, got %v", err)
	}
	if rawHits.Load() != 1 || fallbackHits.Load() != 0 {
		t.Fatalf("incorrect protocol dispatch: explicit upstream %d, fallback/website %d", rawHits.Load(), fallbackHits.Load())
	}
}

func TestL4HTTPSOnlyExtensionAndLegacyFallback(t *testing.T) {
	httpSocket, httpsSocket := l4TestListener(t), l4TestListener(t)
	addr, secureAddr := httpSocket.Addr().String(), httpsSocket.Addr().String()
	policy := l4.Policy{HTTP: addr, Control: addr, HTTPS: secureAddr, MoreHTTPS: true}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s", r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-For"))
	}))
	t.Cleanup(origin.Close)
	var hits atomic.Int32
	legacy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "legacy") }))
	legacy.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			hits.Add(1)
		}
	}
	legacy.StartTLS()
	t.Cleanup(legacy.Close)
	roots := x509.NewCertPool()
	roots.AddCert(legacy.Certificate())
	d := &l4DirectoryFixture{
		site:     store.Site{ID: 1, Domain: "site.test", Enabled: true, PublicURL: "https://site.test", Aliases: []string{"https://alias.test"}, UpstreamURL: origin.URL, Policy: "public"},
		builtin:  l4WebCert(t, roots, 51),
		fallback: store.NodeFallback{HTTPSAddr: legacy.Listener.Addr().String()},
	}
	// Keep an assigned alias without a key. It must not use the legacy
	// passthrough fallback even though the upstream accepts TLS.
	d.builtin.Hosts = []string{"site.test"}
	d.plan = store.L4Snapshot{
		Revision: 1, Features: []l4.Feature{{ID: "opaque", Name: "probe", Kind: "text", Value: "GET /opaque "}},
		Config: policy.Defaults(),
	}
	d.plan.Config.Listeners[1].Rules = []l4.Rule{
		{Action: "forward", Feature: "opaque", Target: &l4.Target{Address: origin.Listener.Addr().String()}},
		{Action: "homeguard-http"},
	}
	ls := boundListeners{httpSocket, httpsSocket}
	_, hub, _ := d.start(t, policy, ls)
	if err := hub.NotifyAndWait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ls[0] != httpSocket || ls[1] != nil {
		t.Fatal("independent listener flags changed the wrong socket")
	}
	// The additional rule can precede HTTP on the HTTPS socket only.
	if v, _ := l4HTTPProbe(t, addr, "http", 1, 0, nil).get(t, "site.test", "/opaque", 200); v != "http 127.0.0.1" {
		t.Fatalf("original HTTP changed %q", v)
	}
	l4OpaqueStream(t, secureAddr)("original untouched")
	if v, _ := l4HTTPProbe(t, secureAddr, "http", 1, 0, nil).get(t, "site.test", "/open", 200); v != "http 127.0.0.1" {
		t.Fatalf("plaintext on mixed port: %q", v)
	}
	site := l4HTTPProbe(t, secureAddr, "https", 2, 51, roots)
	if v, _ := site.get(t, "site.test", "/open", 200); v != "https 127.0.0.1" {
		t.Fatalf("HTTPS on mixed port: %q", v)
	}
	miss := l4HTTPProbe(t, secureAddr, "https", 1, legacy.Certificate().SerialNumber.Int64(), roots)
	miss.tr.TLSClientConfig.ServerName = legacy.Certificate().DNSNames[0]
	if v, _ := miss.get(t, miss.tr.TLSClientConfig.ServerName, "/miss", 200); v != "legacy" {
		t.Fatal("missing legacy TLS passthrough")
	}
	if c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", secureAddr, &tls.Config{RootCAs: roots, ServerName: "alias.test"}); err == nil {
		c.Close()
		t.Fatal("missing website grant established a TLS session")
	}
	origin.Close()
	site.get(t, "site.test", "/open", 502)
	if hits.Load() != 1 {
		t.Fatal("TLS fallback was retried after a website failure")
	}
}
