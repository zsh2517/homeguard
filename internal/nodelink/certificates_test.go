package nodelink

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"homelab-gateway/internal/store"
)

type certNodes struct {
	*testNodes
	pair      store.NodeCertificate
	delivered int
}

func (d *certNodes) NodeCertificates(context.Context, int64) ([]store.NodeCertificate, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.delivered++
	if d.pair.ID == 0 {
		return nil, nil
	}
	n := d.pair
	n.Key = bytes.Clone(n.Key)
	return []store.NodeCertificate{n}, nil
}
func (*certNodes) ForcedSites(context.Context, int64) ([]int64, error) { return []int64{7}, nil }
func (d *certNodes) SiteByDomain(ctx context.Context, domain string) (store.Site, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sites[0], nil
}
func (d *certNodes) SiteForEdit(ctx context.Context, id int64) (store.Site, error) {
	return d.SiteByDomain(ctx, "")
}

func testKeyPair(t *testing.T) store.NodeCertificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"alpha.test", "*.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return store.NodeCertificate{ID: 4, Hosts: []string{"alpha.test", "alias.test"},
		Chain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		Key:   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}
}

func TestCertificateStreamAndHTTP01(t *testing.T) {
	d := &certNodes{testNodes: &testNodes{token: "local-only", auth: json.RawMessage("1"), sites: []store.Site{{
		ID: 7, Domain: "alpha.test", PublicURL: "http://alpha.test", Aliases: []string{"https://alias.test:8443"},
		Enabled: true, NodeIDs: []int64{1},
	}}}, pair: testKeyPair(t)}
	hub := NewServer(d, d.revision, nil)
	hub.ConfigureCertificates(d)
	defer hub.Stop()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := hub.PresentHTTP(ctx, "alpha.test", "abc", "abc.value"); err == nil {
		t.Fatal("offline node accepted")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	control := httptest.NewUnstartedServer(hub.Handler())
	control.Config.Protocols = protocols
	control.Start()
	defer control.Close()
	client, err := NewClient(control.URL, d.token)
	if err != nil {
		t.Fatal(err)
	}
	config := client.EnableTLS()
	done := make(chan struct{})
	go func() { client.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	if err = client.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err = hub.NotifyAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	count := d.delivered
	d.mu.Unlock()
	if count == 0 {
		t.Fatal("certificate was not pushed before first use")
	}
	if err = hub.PresentHTTP(ctx, "alias.test", "abc", "abc.value"); err != nil {
		t.Fatal(err)
	}
	req := func(host, path string) *httptest.ResponseRecorder {
		site, err := client.SiteByDomain(ctx, host)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "http://"+host+path, nil)
		r.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		if handled, _ := client.HandleHTTPS(w, r, site); !handled {
			t.Fatal("fell through to login")
		}
		return w
	}
	if w := req("alias.test", httpChallengePrefix+"abc"); w.Code != 200 || w.Body.String() != "abc.value" {
		t.Fatal("challenge missing")
	}
	if w := req("alias.test", httpChallengePrefix+"bogus"); w.Code != 404 {
		t.Fatal("invalid challenge")
	}
	if w := req("alpha.test", httpChallengePrefix+"abc"); w.Code != 301 {
		t.Fatal("token leaked onto another domain")
	}
	if w := req("alias.test", "/files/a%2Fb?x=5"); w.Code != 301 || w.Header().Get("Location") != "https://alias.test:8443/files/a%2Fb?x=5" {
		t.Fatal(w.Result().Header)
	}
	if err = hub.CleanUpHTTP(ctx, "alias.test", "abc"); err != nil {
		t.Fatal(err)
	}
	if w := req("alias.test", httpChallengePrefix+"abc"); w.Code == 200 {
		t.Fatal("stale challenge")
	}

	// Exercise a real TLS handshake on the in-memory certificate and an SNI
	// not assigned to this gateway (even though the wildcard would match).
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(d.pair.Chain) {
		t.Fatal("bad fixture")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := http.Server{TLSConfig: config, Handler: http.NotFoundHandler()}
	go server.ServeTLS(l, "", "")
	defer server.Close()
	dial := func(domain string) error {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", l.Addr().String(), &tls.Config{ServerName: domain, RootCAs: roots})
		if conn != nil {
			conn.Close()
		}
		return err
	}
	if err = dial("alpha.test"); err != nil {
		t.Fatal(err)
	}
	if err = dial("unassigned.test"); err == nil {
		t.Fatal("unassigned SNI")
	}
	d.mu.Lock()
	d.pair = store.NodeCertificate{}
	d.mu.Unlock()
	if err = hub.NotifyAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	if err = dial("alpha.test"); err == nil {
		t.Fatal("withdrawn certificate remained available")
	}
	if err = hub.PresentHTTP(ctx, "not-assigned.test", "a", "a.key"); err == nil {
		t.Fatal("unassigned challenge")
	}
}

func TestHTTPSPolicy(t *testing.T) {
	site := store.Site{ID: 12, Domain: "alpha.test", Enabled: true, PublicURL: "https://alpha.test"}
	pair := testKeyPair(t)
	state, err := compileSnapshot(&snapshot{Routes: []route{{Site: site}}, Authorization: json.RawMessage("1"),
		Certificates: []store.NodeCertificate{pair}, ForcedSites: []int64{site.ID}, ProxyMode: "xff", ProxyRanges: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pair.Key, make([]byte, len(pair.Key))) {
		t.Fatal("transient key bytes retained")
	}
	c := &Client{state: state, until: time.Now().Add(time.Minute)}
	r := httptest.NewRequest("GET", "http://alpha.test/a", nil)
	r.RemoteAddr = "127.0.0.1:1254"
	r.Header.Set("X-Forwarded-Proto", "https")
	if handled, https := c.HandleHTTPS(httptest.NewRecorder(), r, site); handled || !https {
		t.Fatal("trusted HTTPS proxy redirect loop")
	}
	delete(state.forced, site.ID)
	if handled, https := c.HandleHTTPS(httptest.NewRecorder(), r, site); handled || https {
		t.Fatal("changed legacy forwarding behavior without forced HTTPS")
	}
	state.forced[site.ID] = true
	r.RemoteAddr = "192.0.2.5:1217"
	if handled, https := c.HandleHTTPS(httptest.NewRecorder(), r, site); !handled || https {
		t.Fatal("trusted forwarded protocol from unknown client")
	}
	c.releaseExpiredState()
	if !c.Valid() {
		t.Fatal("discarded a renewed lease")
	}
	r.TLS = &tls.ConnectionState{ServerName: "another.test"}
	w := httptest.NewRecorder()
	if handled, _ := c.HandleHTTPS(w, r, site); !handled || w.Code != http.StatusMisdirectedRequest {
		t.Fatal("Host and SNI mismatch")
	}
	c.until = time.Time{}
	c.releaseExpiredState()
	if c.state != nil {
		t.Fatal("retained expired keys")
	}
	if _, err = c.getCertificate(&tls.ClientHelloInfo{ServerName: "alpha.test"}); !errors.Is(err, errLease) {
		t.Fatal("expired lease still usable")
	}
	s := NewServer(nil, nil, nil)
	defer s.Stop()
	src := &certNodes{testNodes: &testNodes{}, pair: testKeyPair(t)}
	s.ConfigureCertificates(src)
	snapshot := new(snapshot)
	snapshot.Routes = []route{{Site: store.Site{ID: 7}}, {Site: store.Site{ID: 8}}}
	if err = s.loadCertificates(t.Context(), 1, &session{}, snapshot); err != nil || len(snapshot.Certificates) != 0 || src.delivered != 0 {
		t.Fatal("sent TLS keys to legacy or HTTP-only client")
	}
	if len(snapshot.Routes) != 1 || snapshot.Routes[0].Site.ID != 8 {
		t.Fatal("legacy gateway would ignore a forced HTTPS policy")
	}
}

func TestHTTP01RequiresChallengeInAcknowledgedRoute(t *testing.T) {
	d := &certNodes{testNodes: &testNodes{sites: []store.Site{{
		ID: 7, Domain: "alpha.test", Enabled: true, NodeIDs: []int64{1},
	}}}}
	s := NewServer(d, nil, nil)
	defer s.Stop()
	s.ConfigureCertificates(d)
	// An ACK for a rebuilt snapshot that no longer includes this site
	// must not authorize the solver to notify the CA.
	s.active[1] = &session{http01: true, seen: time.Now(), applied: s.generation + 1}
	if err := s.PresentHTTP(t.Context(), "alpha.test", "token", "token.value"); err == nil || len(s.challenges) != 0 {
		t.Fatal("treated an unrelated snapshot as a successful challenge")
	}
}
