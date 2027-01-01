package l4

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var errProxy = errors.New("invalid PROXY protocol header")

// Only the transport peer is checked. An address asserted by a previous
// PROXY header must never authorize reading a second header.
func trustedProxy(addr net.Addr, trusted []string) bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	peer := tcp.AddrPort().Addr().WithZone("").Unmap()
	for _, raw := range trusted {
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			if prefix.Contains(peer) {
				return true
			}
		} else if ip, err := netip.ParseAddr(raw); err == nil && ip.Unmap() == peer {
			return true
		}
	}
	return false
}

type proxiedConn struct {
	net.Conn
	from, to *net.TCPAddr
}

func (c *proxiedConn) RemoteAddr() net.Addr { return c.from }
func (c *proxiedConn) LocalAddr() net.Addr  { return c.to }
func (c *proxiedConn) CloseWrite() error    { return closeWrite(c.Conn) }

// For an enabled, trusted sender a header is mandatory. "auto" chooses between
// the two wire formats. Direct callers outside the trusted ranges are handled
// normally and cannot override the socket addresses.
func readProxy(c net.Conn, r *bufio.Reader, version string) (net.Conn, error) {
	first, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	var src, dst *net.TCPAddr
	switch {
	case first[0] == 'P' && (version == "v1" || version == "auto"):
		src, dst, err = proxyV1(r)
	case first[0] == '\r' && (version == "v2" || version == "auto"):
		src, dst, err = proxyV2(r)
	default:
		err = errProxy
	}
	if err != nil {
		return nil, err
	}
	if src != nil {
		c = &proxiedConn{Conn: c, from: src, to: dst}
	}
	return buffered(c, r), nil
}

func proxyV1(r *bufio.Reader) (*net.TCPAddr, *net.TCPAddr, error) {
	var buf [107]byte
	line := buf[:0]
	for len(line) < len(buf) {
		b, err := r.ReadByte()
		if err != nil {
			return nil, nil, err
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
	}
	if !strings.HasSuffix(string(line), "\r\n") {
		return nil, nil, errProxy
	}
	fields := strings.Split(string(line[:len(line)-2]), " ")
	if len(fields) < 2 || fields[0] != "PROXY" {
		return nil, nil, errProxy
	}
	if fields[1] == "UNKNOWN" {
		return nil, nil, nil
	}
	if len(fields) != 6 || (fields[1] != "TCP4" && fields[1] != "TCP6") {
		return nil, nil, errProxy
	}
	var pair [2]*net.TCPAddr
	for i := range pair {
		ip, err := netip.ParseAddr(fields[i+2])
		if err != nil || ip.Zone() != "" || ip.Is4() != (fields[1] == "TCP4") {
			return nil, nil, errProxy
		}
		port, err := strconv.ParseUint(fields[i+4], 10, 16)
		if err != nil || port == 0 {
			return nil, nil, errProxy
		}
		pair[i] = net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port)))
	}
	return pair[0], pair[1], nil
}

func proxyV2(r io.Reader) (*net.TCPAddr, *net.TCPAddr, error) {
	var header [16]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, nil, err
	}
	if string(header[:12]) != "\r\n\r\n\x00\r\nQUIT\n" {
		return nil, nil, errProxy
	}
	size := int(binary.BigEndian.Uint16(header[14:]))
	switch header[12] {
	case 0x20: // LOCAL, even when an address block is present.
		_, err := io.CopyN(io.Discard, r, int64(size))
		return nil, nil, err
	case 0x21: // PROXY
	default:
		return nil, nil, errProxy
	}
	var width int
	switch header[13] {
	case 0x11:
		width = 4 // TCP over IPv4
	case 0x21:
		width = 16 // TCP over IPv6
	default:
		return nil, nil, errProxy
	}
	n := width*2 + 4
	var data [36]byte
	if size < n {
		return nil, nil, errProxy
	}
	if _, err := io.ReadFull(r, data[:n]); err != nil {
		return nil, nil, err
	}
	// Ignore extension data (including any asserted TLS metadata).
	if _, err := io.CopyN(io.Discard, r, int64(size-n)); err != nil {
		return nil, nil, err
	}
	src := &net.TCPAddr{IP: data[:width], Port: int(binary.BigEndian.Uint16(data[n-4:]))}
	dst := &net.TCPAddr{IP: data[width : width*2], Port: int(binary.BigEndian.Uint16(data[n-2:]))}
	if src.Port == 0 || dst.Port == 0 {
		return nil, nil, errProxy
	}
	return src, dst, nil
}
