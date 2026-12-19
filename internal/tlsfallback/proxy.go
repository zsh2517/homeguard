package tlsfallback

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
)

func proxyEndpoint(addr net.Addr) (netip.AddrPort, error) {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || tcp == nil || tcp.Port < 1 || tcp.Port > 65535 {
		return netip.AddrPort{}, errors.New("invalid TCP endpoint for PROXY header")
	}
	// Interface zones are local to this host, and must not go on the wire.
	ip, ok := netip.AddrFromSlice(tcp.IP)
	if !ok {
		return netip.AddrPort{}, errors.New("invalid IP for PROXY header")
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(tcp.Port)), nil
}

// writeProxyHeader sends the inbound socket endpoints in a single write,
// before the original TLS ClientHello. A partial header invalidates the stream.
func writeProxyHeader(w io.Writer, version string, src, dst net.Addr) error {
	if version == "" {
		return nil
	}
	from, err := proxyEndpoint(src)
	if err != nil {
		return err
	}
	to, err := proxyEndpoint(dst)
	if err != nil {
		return err
	}
	if from.Addr().Is4() != to.Addr().Is4() {
		return errors.New("mismatched address families for PROXY header")
	}

	var header []byte
	switch version {
	case "v1":
		family := "TCP6"
		if from.Addr().Is4() {
			family = "TCP4"
		}
		header = fmt.Appendf(nil, "PROXY %s %s %s %d %d\r\n", family, from.Addr(), to.Addr(), from.Port(), to.Port())
	case "v2":
		// Signature, version 2 + PROXY, then STREAM family and payload size.
		header = append(make([]byte, 0, 52), "\r\n\r\n\x00\r\nQUIT\n\x21"...)
		if from.Addr().Is4() {
			header = append(header, 0x11, 0, 12)
		} else {
			header = append(header, 0x21, 0, 36)
		}
		header = append(header, from.Addr().AsSlice()...)
		header = append(header, to.Addr().AsSlice()...)
		header = binary.BigEndian.AppendUint16(header, from.Port())
		header = binary.BigEndian.AppendUint16(header, to.Port())
	default:
		return errors.New("unsupported PROXY protocol version")
	}
	n, err := w.Write(header)
	if err == nil && n != len(header) {
		return io.ErrShortWrite
	}
	return err
}
