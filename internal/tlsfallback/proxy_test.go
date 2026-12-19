package tlsfallback

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

func TestProxyHeaderWireFormat(t *testing.T) {
	// Dual-stack listeners may report a mapped IPv4 peer and a 4-byte local IP.
	src4 := &net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 49153}
	dst4 := &net.TCPAddr{IP: net.ParseIP("198.51.100.2").To4(), Port: 443}
	src6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 65535}
	dst6 := &net.TCPAddr{IP: net.ParseIP("2001:db8:1::2"), Port: 8443, Zone: "eth0"}
	const v2 = "\r\n\r\n\x00\r\nQUIT\n\x21"
	for _, tc := range []struct {
		name, version string
		src, dst      net.Addr
		want          string
	}{
		{"off", "", nil, nil, ""},
		{"v1-ipv4", "v1", src4, dst4, "PROXY TCP4 192.0.2.1 198.51.100.2 49153 443\r\n"},
		{"v1-ipv6", "v1", src6, dst6, "PROXY TCP6 2001:db8::1 2001:db8:1::2 65535 8443\r\n"},
		{"v2-ipv4", "v2", src4, dst4, v2 + "\x11\x00\x0c" +
			"\xc0\x00\x02\x01\xc6\x33\x64\x02\xc0\x01\x01\xbb"},
		{"v2-ipv6", "v2", src6, dst6, v2 + "\x21\x00\x24" +
			"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01" +
			"\x20\x01\x0d\xb8\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\xff\xff\x20\xfb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := writeProxyHeader(&out, tc.version, tc.src, tc.dst); err != nil {
				t.Fatal(err)
			}
			if out.String() != tc.want {
				t.Fatalf("got %x, want %x", out.Bytes(), tc.want)
			}
		})
	}
}

func TestProxyHeaderValidation(t *testing.T) {
	ok := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	var out bytes.Buffer
	for _, bad := range []net.Addr{
		nil, (*net.TCPAddr)(nil), &net.UDPAddr{IP: ok.IP, Port: ok.Port},
		&net.TCPAddr{IP: net.IPv6loopback, Port: ok.Port},
		&net.TCPAddr{IP: net.IP{1, 2}, Port: ok.Port},
		&net.TCPAddr{IP: ok.IP, Port: 0},
		&net.TCPAddr{IP: ok.IP, Port: -1},
		&net.TCPAddr{IP: ok.IP, Port: 65536},
	} {
		if writeProxyHeader(&out, "v1", bad, ok) == nil || writeProxyHeader(&out, "v2", ok, bad) == nil {
			t.Errorf("accepted invalid endpoint %v", bad)
		}
	}
	if writeProxyHeader(&out, "v3", ok, ok) == nil || out.Len() != 0 {
		t.Fatal("accepted or wrote an invalid header")
	}
}

type proxyShortWriter struct{ err error }

func (w proxyShortWriter) Write(p []byte) (int, error) { return len(p) - 1, w.err }

func TestProxyHeaderWriteFailure(t *testing.T) {
	a := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	if err := writeProxyHeader(proxyShortWriter{}, "v1", a, a); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	if err := writeProxyHeader(proxyShortWriter{io.ErrClosedPipe}, "v2", a, a); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write error: %v", err)
	}
}
