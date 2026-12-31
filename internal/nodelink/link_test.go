package nodelink

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"homelab-gateway/internal/clientip"
	"homelab-gateway/internal/store"
)

type testNodes struct {
	mu       sync.Mutex
	token    string
	sites    []store.Site
	auth     json.RawMessage
	fallback store.NodeFallback
}

func (d *testNodes) NodeFallback(_ context.Context, id int64) (store.NodeFallback, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.fallback, nil
}

func (d *testNodes) NodeByToken(_ context.Context, token string) (store.GatewayNode, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if token != d.token || d.token == "" {
		return store.GatewayNode{}, sql.ErrNoRows
	}
	return store.GatewayNode{ID: 1}, nil
}
func (d *testNodes) NodeSites(_ context.Context, id int64) ([]store.Site, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id != 1 {
		return nil, sql.ErrNoRows
	}
	return append([]store.Site(nil), d.sites...), nil
}
func (*testNodes) TouchNode(context.Context, int64) error { return nil }
func (*testNodes) ReportNodeConfig(context.Context, int64, store.NodeReport, [32]byte) error {
	return nil
}
func (*testNodes) DataPlaneIdentityHeaderKey(context.Context, store.Site) (string, error) {
	return "configured", nil
}
func (*testNodes) ProxySettings() clientip.Policy { return clientip.Policy{Mode: "direct"} }
func (d *testNodes) revision(context.Context) (json.RawMessage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.auth, nil
}

func TestNodeStreamAndAssignment(t *testing.T) {
	d := &testNodes{token: "example-test-token", auth: json.RawMessage("1"), sites: []store.Site{{
		ID: 7, Enabled: true, Domain: "alpha.test", PublicURL: "http://alpha.test", Aliases: []string{"https://alias.test:8443"},
		PathAllowlist: "^/public$",
		CachePolicy: &store.CachePolicy{Mode: "no_store", Rules: []store.CacheRule{
			{Pattern: "^/public$", Mode: "custom", MaxAge: 90, MustRevalidate: true},
		}},
		ShowSiteNameOnError: true, IdentityHeaders: &store.IdentityHeaders{Enabled: true, HasKey: true},
	}}}
	node := NewServer(d, d.revision, func(_ context.Context, id int64, b []byte) ([]byte, error) {
		if id != 1 {
			return nil, errors.New("wrong node")
		}
		return b, nil
	})
	mux := http.NewServeMux()
	mux.Handle(ServicePrefix, node.Handler())
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	// Exercise the actual plaintext HTTP/2 negotiation alongside ordinary HTTP
	// on the same listener (also verifies the SELF :authority override).
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "control.test" {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})}
	go server.Serve(l)
	t.Cleanup(func() { node.Stop(); server.Close() })
	origin := "http://" + l.Addr().String()
	stream, err := NewClient(origin, d.token, "control.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { stream.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	if err = stream.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	site, err := stream.SiteByDomain(ctx, "Alias.Test.")
	if err != nil || site.ID != 7 || site.PublicURL != "https://alias.test:8443" || site.Domain != "alias.test" || !site.ShowSiteNameOnError {
		t.Fatalf("wrong alias route: %#v, %v", site, err)
	}
	public := httptest.NewRequest("GET", "/public?q=1", nil).URL
	if !site.AllowsPath(public) {
		t.Fatal("snapshot lost the path allowlist on an alias")
	}
	if rule := site.CacheRuleFor(public); rule.Mode != "custom" || rule.MaxAge != 90 || !rule.MustRevalidate {
		t.Fatalf("snapshot lost the cache rule on an alias: %+v", rule)
	}
	d.mu.Lock()
	d.sites[0].PathAllowlist = ""
	d.sites[0].CachePolicy = &store.CachePolicy{Mode: "follow"}
	d.mu.Unlock()
	if err := node.NotifyAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"alpha.test", "alias.test"} {
		updated, err := stream.SiteByDomain(ctx, host)
		if err != nil || updated.AllowsPath(public) {
			t.Fatalf("allowlist was not revoked on %s: %v", host, err)
		}
		if updated.CacheRuleFor(public).Mode != "follow" {
			t.Fatalf("stale cache policy on %s", host)
		}
	}
	key, err := stream.IdentityKey(ctx, site)
	if err != nil || key != "configured" {
		t.Fatal("route-specific identity key missing")
	}
	if _, err = stream.SiteByDomain(ctx, "other.test"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unexpected unassigned route: %v", err)
	}
	r := httptest.NewRequest("GET", "http://other.test/", nil)
	checkFallback := func(wantHTTP, wantTLS, wantProto string) {
		t.Helper()
		if stream.HTTPSFallbackEnabled() != (wantTLS != "") || stream.HTTPFallback(r, "other.test") != wantHTTP {
			t.Fatal("stale or incorrect fallback on active stream")
		}
		if addr, proto := stream.HTTPSFallback("OTHER.test"); addr != wantTLS || proto != wantProto {
			t.Fatalf("unexpected passthrough target %q %q", addr, proto)
		}
		for _, host := range []string{"alpha.test", "ALIAS.test.", ""} {
			if addr, _ := stream.HTTPSFallback(host); addr != "" || stream.HTTPFallback(r, host) != "" {
				t.Fatalf("matched or empty name %q went to fallback", host)
			}
		}
	}
	checkFallback("", "", "")
	for _, f := range []store.NodeFallback{
		{HTTPURL: "http://other-server:8080"},
		{HTTPURL: "http://other-server:8080", HTTPSAddr: "edge:443", ProxyProtocol: "v2"},
		{HTTPSAddr: "edge:443"},
		{},
	} {
		d.mu.Lock()
		d.fallback = f
		d.mu.Unlock()
		if err := node.NotifyAndWait(ctx); err != nil {
			t.Fatal(err)
		}
		checkFallback(f.HTTPURL, f.HTTPSAddr, f.ProxyProtocol)
	}
	response, err := stream.Call(ctx, []byte("example"))
	if err != nil || string(response) != "example" {
		t.Fatalf("node admission: %s %v", response, err)
	}
	second, err := NewClient(origin, d.token, "control.test")
	if err != nil {
		t.Fatal(err)
	}
	defer second.conn.Close()
	if code := status.Code(second.runStream(ctx)); code != codes.AlreadyExists {
		t.Fatalf("duplicate stream: %v", code)
	}
	if !stream.Valid() {
		t.Fatal("duplicate stream displaced current node")
	}

	d.mu.Lock()
	d.sites = nil
	d.auth = json.RawMessage("2")
	d.mu.Unlock()
	if err = node.NotifyAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = stream.SiteByDomain(ctx, "alias.test"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("removed alias survived acknowledgement")
	}
	rev, err := stream.Authorization()
	if err != nil || string(rev) != "2" {
		t.Fatal("stale authorization after acknowledgement")
	}
	d.mu.Lock()
	d.token = ""
	d.mu.Unlock()
	if err = node.NotifyAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Call(ctx, []byte("example")); err == nil {
		t.Fatal("deleted node used admission")
	}
	if stream.Valid() {
		t.Fatal("removed node retained a lease after the controller observed revocation")
	}
	cancel()
	<-done
	// A new registration can take the released slot. Stop must interrupt a
	// live bidirectional stream even when served through net/http ServeHTTP.
	d.mu.Lock()
	d.token = "example-test-token"
	d.mu.Unlock()
	reconnectCtx, finish := context.WithTimeout(context.Background(), 5*time.Second)
	defer finish()
	reconnected := make(chan error, 1)
	go func() { reconnected <- second.runStream(reconnectCtx) }()
	if err = second.WaitReady(reconnectCtx); err != nil {
		t.Fatal("reconnect after removal:", err)
	}
	stopped := make(chan struct{})
	go func() { node.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-reconnectCtx.Done():
		t.Fatal("gRPC Stop blocked on an active HTTP/2 stream")
	}
	select {
	case <-reconnected:
	case <-reconnectCtx.Done():
		t.Fatal("stream remained open after gRPC Stop")
	}
}

func TestRejectInvalidPathAllowlistSnapshot(t *testing.T) {
	_, err := compileSnapshot(&snapshot{Authorization: json.RawMessage("1"), ProxyMode: "direct",
		Routes: []route{{Site: store.Site{Enabled: true, PublicURL: "https://site.test", PathAllowlist: "^/public\n["}}}})
	if err == nil {
		t.Fatal("accepted invalid rule in gateway snapshot")
	}
}

func TestRejectInvalidCachePolicySnapshot(t *testing.T) {
	site := store.Site{Enabled: true, PublicURL: "https://site.test", CachePolicy: &store.CachePolicy{
		Mode: "static", Rules: []store.CacheRule{{Pattern: "[", Mode: "force"}},
	}}
	if _, err := compileSnapshot(&snapshot{Authorization: json.RawMessage("1"), ProxyMode: "direct",
		Routes: []route{{Site: site}}}); err == nil {
		t.Fatal("accepted invalid cache policy in gateway snapshot")
	}
}

func TestFallbackRespectsTrustedTLSProxy(t *testing.T) {
	state, err := compileSnapshot(&snapshot{Authorization: json.RawMessage("1"), ProxyMode: "xff", ProxyRanges: "127.0.0.1",
		Fallback: &store.NodeFallback{HTTPURL: "http://other.test", HTTPSAddr: "other.test:443"}})
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{state: state, until: time.Now().Add(time.Minute)}
	r := httptest.NewRequest("GET", "http://unknown.test/", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.RemoteAddr = "127.0.0.1:5555"
	if c.HTTPFallback(r, "unknown.test") != "" {
		t.Fatal("decrypted HTTPS used the HTTP fallback")
	}
	r.RemoteAddr = "192.0.2.5:5555"
	if c.HTTPFallback(r, "unknown.test") == "" {
		t.Fatal("untrusted header suppressed HTTP fallback")
	}
}

func TestDisabledControlOriginsNeverFallBack(t *testing.T) {
	state, err := compileSnapshot(&snapshot{
		ProxyMode:     "direct",
		Authorization: json.RawMessage("1"),
		Fallback:      &store.NodeFallback{HTTPURL: "http://other.test", HTTPSAddr: "other.test:443"},
		Routes:        []route{{Site: store.Site{ID: 2, IsControl: true, PublicURL: "https://guard.test", Aliases: []string{"https://alias.test"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{state: state, until: time.Now().Add(time.Minute)}
	c.ReserveControlHost("issuer.test")
	for _, name := range []string{"guard.test", "alias.test", "ISSUER.TEST."} {
		r := httptest.NewRequest("GET", "http://"+name+"/login", nil)
		if addr, _ := c.HTTPSFallback(name); addr != "" || c.HTTPFallback(r, name) != "" {
			t.Fatalf("control host %s fell back to another server", name)
		}
	}
	if addr, _ := c.HTTPSFallback("other-host.test"); addr == "" {
		t.Fatal("ordinary fallback was disabled")
	}
}

func TestExpiredSnapshotCannotServe(t *testing.T) {
	c := &Client{state: &localState{auth: json.RawMessage("1"), fallback: store.NodeFallback{HTTPURL: "http://edge.test", HTTPSAddr: "edge.test:443"}}, until: time.Now().Add(-time.Second)}
	if addr, _ := c.HTTPSFallback("other.test"); addr != "" || c.HTTPSFallbackEnabled() || c.HTTPFallback(httptest.NewRequest("GET", "/", nil), "other.test") != "" {
		t.Fatal("expired snapshot could still forward unmatched traffic")
	}
	if c.Valid() {
		t.Fatal("expired lease is valid")
	}
	if _, err := c.Authorization(); err == nil {
		t.Fatal("expired authentication snapshot is usable")
	}
	if _, err := c.SiteByDomain(context.Background(), "example"); !errors.Is(err, errLease) {
		t.Fatal("expired route table is usable")
	}
}
