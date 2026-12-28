package certissuer

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const maxAuthoritativeServers = 8

// Only discover servers for the zone selected at write time. This can be
// _acme-challenge itself when the challenge name has its own NS delegation.
func authoritativeServers(ctx context.Context, zone string) []string {
	return discoverAuthorities(ctx, &net.Resolver{PreferGo: true}, zone)
}

func discoverAuthorities(ctx context.Context, resolver *net.Resolver, zone string) []string {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	servers, _ := resolver.LookupNS(ctx, dns.Fqdn(zone))
	hosts := make(map[string]bool)
	var addresses [maxAuthoritativeServers][]netip.Addr
	var wg sync.WaitGroup
	for _, server := range servers {
		host := dns.CanonicalName(server.Host)
		if hosts[host] {
			continue
		}
		i := len(hosts)
		hosts[host] = true
		wg.Go(func() {
			addresses[i], _ = resolver.LookupNetIP(ctx, "ip", host)
		})
		if len(hosts) == maxAuthoritativeServers {
			break
		}
	}
	wg.Wait()

	// Give each NS a turn before using spare slots for additional addresses.
	seen := make(map[netip.Addr]bool)
	var targets, extra []string
	for _, ips := range addresses {
		first := true
		for _, ip := range ips {
			ip = ip.Unmap()
			if seen[ip] || !publicDNSAddress(ip) {
				continue
			}
			seen[ip] = true
			addr := netip.AddrPortFrom(ip, 53).String()
			if first {
				targets = append(targets, addr)
				first = false
			} else if len(extra) < maxAuthoritativeServers {
				extra = append(extra, addr)
			}
		}
	}
	targets = append(targets, extra...)
	return targets[:min(len(targets), maxAuthoritativeServers)]
}

// NS answers are untrusted. IsGlobalUnicast also includes shared, reserved,
// documentation and benchmarking ranges. Avoid IPv6 transition mechanisms.
var globalDNSIPv6 = netip.MustParsePrefix("2000::/3")
var nonPublicDNSRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:2::/48"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

func publicDNSAddress(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && !globalDNSIPv6.Contains(ip) {
		return false
	}
	for _, reserved := range nonPublicDNSRanges {
		if reserved.Contains(ip) {
			return false
		}
	}
	return true
}

// The bool distinguishes an authoritative negative response from an
// unreachable server or a response that cannot establish propagation.
func authoritativeTXT(ctx context.Context, server, name string) ([]string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	name = dns.Fqdn(name)
	q := new(dns.Msg).SetQuestion(name, dns.TypeTXT)
	q.RecursionDesired = false
	q.SetEdns0(1232, false)
	client := dns.Client{Net: "udp"}
	reply, _, err := client.ExchangeContext(ctx, q, server)
	if err == nil && reply.Truncated {
		client.Net = "tcp"
		reply, _, err = client.ExchangeContext(ctx, q, server)
	}
	if err != nil || reply.Truncated || !reply.Response || !reply.Authoritative ||
		reply.Opcode != dns.OpcodeQuery || len(reply.Question) != 1 {
		return nil, false
	}
	question := reply.Question[0]
	if !strings.EqualFold(question.Name, name) || question.Qtype != dns.TypeTXT || question.Qclass != dns.ClassINET {
		return nil, false
	}
	if reply.Rcode != dns.RcodeSuccess {
		return nil, reply.Rcode == dns.RcodeNameError
	}
	var values []string
	for _, rr := range reply.Answer {
		if txt, ok := rr.(*dns.TXT); ok && txt.Hdr.Class == dns.ClassINET && strings.EqualFold(txt.Hdr.Name, name) {
			values = append(values, strings.Join(txt.Txt, ""))
		}
	}
	return values, true
}
