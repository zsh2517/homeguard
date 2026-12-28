package certissuer

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// Serve UDP and TCP on the same loopback port, including resolver discovery.
func loopbackDNS(t *testing.T, answer func(network string, reply *dns.Msg)) string {
	t.Helper()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tcp.Addr().String()
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	for _, srv := range []*dns.Server{{Listener: tcp}, {PacketConn: udp}} {
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		srv.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			reply := new(dns.Msg).SetReply(req)
			reply.Authoritative = true
			answer(w.LocalAddr().Network(), reply)
			if err := w.WriteMsg(reply); err != nil {
				t.Error(err)
			}
		})
		done := make(chan error, 1)
		go func() { done <- srv.ActivateAndServe() }()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("DNS server failed to start: %v", err)
		}
		t.Cleanup(func() {
			if err := srv.Shutdown(); err != nil {
				t.Error(err)
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	return addr
}

func TestDiscoverAuthorities(t *testing.T) {
	const zone = "_acme-challenge.example.test."
	addr := loopbackDNS(t, func(_ string, reply *dns.Msg) {
		q := reply.Question[0]
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET}
		switch q.Name {
		case zone:
			if q.Qtype != dns.TypeNS {
				t.Errorf("unexpected question %v", q)
			}
			for _, ns := range []string{"a.example.test.", "b.example.test.", "c.example.test."} {
				reply.Answer = append(reply.Answer, &dns.NS{Hdr: hdr, Ns: ns})
			}
		case "a.example.test.":
			if q.Qtype == dns.TypeA {
				for i := byte(1); i <= 10; i++ {
					reply.Answer = append(reply.Answer, &dns.A{Hdr: hdr, A: net.IPv4(8, 8, 8, i)})
				}
			}
		case "b.example.test.":
			if q.Qtype == dns.TypeAAAA {
				reply.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2606:4700:4700::1111")}}
			}
		case "c.example.test.":
			if q.Qtype == dns.TypeA {
				reply.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4(127, 0, 0, 1)}, &dns.A{Hdr: hdr, A: net.IPv4(8, 8, 8, 1)}}
			}
		default:
			t.Errorf("unexpected DNS name %q", q.Name)
		}
	})
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	got := discoverAuthorities(t.Context(), resolver, strings.TrimSuffix(zone, "."))
	if len(got) != 8 || !slices.Contains(got[:2], "[2606:4700:4700::1111]:53") {
		t.Fatalf("did not prioritize distinct servers: %v", got)
	}
	slices.Sort(got)
	if len(slices.Compact(got)) != 8 || slices.Contains(got, "127.0.0.1:53") {
		t.Fatalf("duplicate or private targets: %v", got)
	}
}

func TestRejectNonPublicDNSAddresses(t *testing.T) {
	for _, addr := range []string{
		"0.0.0.1", "10.1.1.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
		"172.16.1.1", "192.168.0.1", "198.18.1.1", "224.0.0.1", "240.1.1.1",
		"::", "::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2001:db8::1", "fc00::1", "fe80::1",
	} {
		if publicDNSAddress(netip.MustParseAddr(addr).Unmap()) {
			t.Errorf("accepted non-public address %s", addr)
		}
	}
}

func TestAuthoritativeTXT(t *testing.T) {
	addr := loopbackDNS(t, func(network string, reply *dns.Msg) {
		q := reply.Question[0]
		if reply.RecursionDesired || q.Qtype != dns.TypeTXT || q.Qclass != dns.ClassINET {
			t.Errorf("expected non-recursive TXT query, got %v", reply)
		}
		switch q.Name {
		case "tcp.test.":
			if network == "udp" {
				reply.Truncated = true
				reply.Authoritative = false
				return
			}
		case "udp.test.":
			if network != "udp" {
				t.Errorf("unexpected transport: %s", network)
			}
		case "nodata.test.":
			return
		case "nxdomain.test.":
			reply.Rcode = dns.RcodeNameError
			return
		case "error.test.":
			reply.Rcode = dns.RcodeServerFailure
		case "recursive.test.":
			reply.Authoritative = false
		case "mismatch.test.":
			reply.Question[0].Name = "other.test."
		}
		hdr := dns.RR_Header{Name: strings.ToUpper(q.Name), Rrtype: dns.TypeTXT, Class: dns.ClassINET}
		reply.Answer = []dns.RR{&dns.TXT{Hdr: hdr, Txt: []string{"part", "one"}}, &dns.TXT{Hdr: hdr, Txt: []string{"two"}}}
		hdr.Name = "other.test."
		reply.Answer = append(reply.Answer, &dns.TXT{Hdr: hdr, Txt: []string{"wrong"}})
	})
	for _, tc := range []struct {
		name string
		ok   bool
		want []string
	}{
		{"udp.test", true, []string{"partone", "two"}},
		{"tcp.test.", true, []string{"partone", "two"}},
		{"nodata.test.", true, nil},
		{"nxdomain.test.", true, nil},
		{"error.test.", false, nil},
		{"recursive.test.", false, nil},
		{"mismatch.test.", false, nil},
	} {
		got, ok := authoritativeTXT(t.Context(), addr, tc.name)
		if ok != tc.ok || !slices.Equal(got, tc.want) {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}
