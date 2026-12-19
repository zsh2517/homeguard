// Package clientip derives a visitor's address from the TCP peer and explicitly
// trusted reverse proxies. It does not alter the connection's RemoteAddr.
package clientip

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

type Policy struct {
	Mode     string
	prefixes []netip.Prefix
}

func ParsePolicy(mode, ranges string) (Policy, error) {
	switch mode {
	case "direct", "xff", "real_ip", "cloudflare":
	default:
		return Policy{}, errors.New("请选择有效的来源 IP 模式。")
	}
	p := Policy{Mode: mode}
	seen := make(map[netip.Prefix]bool)
	for _, value := range strings.Fields(ranges) {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			ip, err := netip.ParseAddr(value)
			if err != nil || ip.Zone() != "" {
				return Policy{}, fmt.Errorf("无效的代理 IP 或 CIDR：%s", value)
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		if !seen[prefix] {
			p.prefixes = append(p.prefixes, prefix)
			seen[prefix] = true
		}
	}
	if mode != "direct" && len(p.prefixes) == 0 {
		return Policy{}, errors.New("请至少填写一个可信前置代理 IP 或 CIDR。")
	}
	return p, nil
}

func (p Policy) Ranges() string {
	ranges := make([]string, len(p.prefixes))
	for i, prefix := range p.prefixes {
		ranges[i] = prefix.String()
	}
	return strings.Join(ranges, "\n")
}

func (p Policy) trusted(ip netip.Addr) bool {
	for _, prefix := range p.prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func parseIP(s string) netip.Addr {
	s = strings.TrimSpace(s)
	ip, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}
		}
		ip = ap.Addr()
	}
	if ip.Zone() != "" {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func (p Policy) resolve(peer netip.Addr, header http.Header) netip.Addr {
	if !peer.IsValid() || p.Mode == "direct" || !p.trusted(peer) {
		return peer
	}
	if p.Mode == "xff" {
		// Successive proxies append their peer to the right, possibly in
		// separate header lines. Stop before considering any client-supplied prefix.
		values := header.Values("X-Forwarded-For")
		current := peer
		hops := 0
		for i := len(values) - 1; i >= 0; i-- {
			line := values[i]
			for {
				last := strings.LastIndexByte(line, ',')
				current = parseIP(line[last+1:])
				hops++
				if !current.IsValid() || hops > 64 {
					return peer
				}
				if !p.trusted(current) {
					return current
				}
				if last == -1 {
					break
				}
				line = line[:last]
			}
		}
		return current
	}
	name := "X-Real-IP"
	if p.Mode == "cloudflare" {
		name = "CF-Connecting-IP"
	}
	if values := header.Values(name); len(values) == 1 {
		if addr := parseIP(values[0]); addr.IsValid() {
			return addr
		}
	}
	return peer
}

type clientKey struct{}

// Only a configured trusted proxy may assert that it terminated TLS.
func (p Policy) IsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	values := r.Header.Values("X-Forwarded-Proto")
	return p.Mode != "direct" && p.trusted(peerAddress(r.RemoteAddr)) &&
		len(values) == 1 && strings.EqualFold(values[0], "https")
}

// Request attaches the address once at the listener, before authentication,
// auditing and forwarding. Each request uses one consistent policy snapshot.
func (p Policy) Request(r *http.Request) *http.Request {
	peer := peerAddress(r.RemoteAddr)
	addr := p.resolve(peer, r.Header)
	if addr == peer {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), clientKey{}, addr))
}

func FromRequest(r *http.Request) netip.Addr {
	if addr, ok := r.Context().Value(clientKey{}).(netip.Addr); ok {
		return addr
	}
	return peerAddress(r.RemoteAddr)
}

func peerAddress(remote string) netip.Addr {
	if peer, err := netip.ParseAddrPort(remote); err == nil {
		return peer.Addr().WithZone("").Unmap()
	}
	return parseIP(remote)
}
