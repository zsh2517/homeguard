package nodelink

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"
	"homelab-gateway/internal/l4"
	"homelab-gateway/internal/store"
)

func TestL4CapabilityDeclaration(t *testing.T) {
	p := l4.Policy{HTTP: ":80", MoreHTTP: true, AllowedPorts: "9001-9010"}
	client := &Client{upgradeTransport: true}
	client.ConfigureL4(p, nil)
	md, ok := metadata.FromOutgoingContext(client.l4Metadata(t.Context()))
	if !ok {
		t.Fatal("capability missing")
	}
	receive := func(m metadata.MD) *l4.Policy {
		return incomingPolicy(metadata.NewIncomingContext(context.Background(), m))
	}
	if got := receive(md); got == nil || *got != p {
		t.Fatalf("without TLS declaration got %+v", got)
	}
	md.Set("homeguard-tls", "true")
	p.Secure = true
	if got := receive(md); got == nil || *got != p {
		t.Fatalf("secure declaration got %+v", got)
	}
	for _, bad := range []metadata.MD{
		nil, metadata.Join(md, md), metadata.Pairs(policyHeader, "{}"),
		metadata.Pairs(policyHeader, `{"http":":80","allowed_ports":"70000"}`),
		metadata.Pairs(policyHeader, string(bytes.Repeat([]byte{' '}, 8193))),
	} {
		if receive(bad) != nil {
			t.Fatal("accepted invalid policy")
		}
	}
}

func TestL4SnapshotValidationAndWithdrawal(t *testing.T) {
	p := l4.Policy{HTTP: ":80", AllowedPorts: "9001", Secure: true}
	c := &Client{policy: &p}
	makeSnapshot := func() *snapshot {
		cfg := p.Defaults()
		cfg.Listeners = append(cfg.Listeners, l4.Listener{Kind: "extra", Address: "127.0.0.1:9001", TLS: []l4.Rule{
			{Action: "terminate", SNI: "alpha.test", Certificate: "4", Target: &l4.Target{Address: "localhost:5000"}},
		}})
		return &snapshot{Authorization: json.RawMessage("1"), ProxyMode: "direct", L4: &store.L4Snapshot{
			Config: cfg, Materials: map[string]store.NodeCertificate{"server:4": testKeyPair(t)},
		}}
	}
	check := func(w *snapshot, accepted, hasPlan bool) *localState {
		t.Helper()
		s, err := c.compileState(w)
		if err != nil || s.rejected == accepted || (s.l4 != nil) != hasPlan {
			t.Fatalf("accepted=%v, hasPlan=%v, state=%+v, err=%v", accepted, hasPlan, s, err)
		}
		if w.L4 != nil {
			for _, m := range w.L4.Materials {
				if !bytes.Equal(m.Key, make([]byte, len(m.Key))) {
					t.Fatal("retained PEM key")
				}
			}
		}
		return s
	}
	valid := check(makeSnapshot(), true, true)
	if valid.l4.Certificates["4"].PrivateKey == nil || valid.certs["alpha.test"] != nil {
		t.Fatal("L4 certificate escaped into web namespace or was lost")
	}
	w := makeSnapshot()
	w.L4.Config.Listeners[1].Address = ":9002"
	check(w, false, false)
	w = makeSnapshot()
	w.L4.Materials["client:4"] = testKeyPair(t)
	check(w, false, false)
	w = makeSnapshot()
	w.L4.Materials = nil
	s := check(w, false, true)
	if len(s.l4.Config.Listeners[1].TLS) != 1 || len(s.l4.Certificates) != 0 {
		t.Fatal("revoked route must retain its position and fail closed")
	}
	w.L4.Issue = "certificate withdrawn"
	check(w, true, true)
	// The old control plane never declares a plan. Keep its fallback.
	s = check(&snapshot{Authorization: json.RawMessage("1"), ProxyMode: "direct",
		Fallback: &store.NodeFallback{HTTPSAddr: "127.0.0.1:8443", ProxyProtocol: "v2"}}, true, true)
	if len(s.l4.Config.Listeners) != 1 || s.l4.Config.Listeners[0].TLSFallback != nil {
		t.Fatal("added HTTPS to a plain HTTP node")
	}
	p.HTTPS = ":443"
	s = check(&snapshot{Authorization: json.RawMessage("1"), ProxyMode: "direct",
		Fallback: &store.NodeFallback{HTTPSAddr: "127.0.0.1:8443", ProxyProtocol: "v2"}}, true, true)
	if dst := s.l4.Config.Listeners[1].TLSFallback; dst == nil || dst.Proxy != "v2" || dst.Address != "127.0.0.1:8443" {
		t.Fatal("lost legacy HTTPS fallback")
	}
	c.state = valid
	c.until = time.Now().Add(time.Minute)
	if !c.L4Ready(valid.l4) || c.L4Ready(s.l4) {
		t.Fatal("wrong lease or stale configuration")
	}
	released := false
	c.applyL4 = func(plan *l4.Plan) error { released = plan == nil; return nil }
	c.until = time.Now().Add(-time.Second)
	c.releaseExpiredState()
	if !released || c.L4Ready(valid.l4) {
		t.Fatal("expired lease retained listeners")
	}
}
