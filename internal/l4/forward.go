package l4

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"

	"homelab-gateway/internal/tlsfallback"
)

// Release the pre-read buffer after replay instead of retaining one for the
// entire lifetime of a long-running tunnel. Expose half-close through wrappers.
type replayConn struct {
	net.Conn
	prefix []byte
}

func buffered(c net.Conn, input *bufio.Reader) net.Conn {
	if input.Buffered() == 0 {
		return c
	}
	p, _ := input.Peek(input.Buffered())
	return &replayConn{Conn: c, prefix: p}
}
func (c *replayConn) Read(p []byte) (int, error) {
	if len(c.prefix) == 0 {
		return c.Conn.Read(p)
	}
	n := copy(p, c.prefix)
	c.prefix = c.prefix[n:]
	if len(c.prefix) == 0 {
		c.prefix = nil
	}
	return n, nil
}
func (c *replayConn) CloseWrite() error { return closeWrite(c.Conn) }
func closeWrite(c net.Conn) error {
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}

func (f *flow) identity(id, serverName string) (tls.Certificate, error) {
	cert, ok := f.Certificates[id]
	if !ok || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return tls.Certificate{}, errors.New("TLS identity is unavailable")
	}
	if cert.Leaf == nil {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, err
		}
		cert.Leaf = leaf
	}
	now := time.Now()
	if now.Before(cert.Leaf.NotBefore) || !now.Before(cert.Leaf.NotAfter) {
		return tls.Certificate{}, errors.New("TLS identity validity check failed")
	}
	if serverName != "" {
		if err := cert.Leaf.VerifyHostname(serverName); err != nil {
			return tls.Certificate{}, err
		}
	}
	return cert, nil
}

func (f *flow) upstreamTLS(t *Target) (*tls.Config, error) {
	name := t.ServerName
	if name == "" {
		host, _, err := net.SplitHostPort(t.Address)
		if err != nil {
			return nil, err
		}
		name = host
	}
	cfg := &tls.Config{ServerName: name, NextProtos: t.ALPN, InsecureSkipVerify: t.Insecure} // explicit per-target policy
	if t.Trust != "" {
		cfg.RootCAs = f.Trust[t.Trust]
		if cfg.RootCAs == nil {
			return nil, errors.New("selected trust anchor is unavailable")
		}
	}
	if t.ClientCert != "" {
		cert, err := f.identity(t.ClientCert, "")
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// Check the resolved endpoint before connect(2). Testing after dialing would
// create a chain of accepted connections on a server-first direct route.
func (f *flow) checkEndpoint(_ context.Context, _ string, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	dst := net.TCPAddrFromAddrPort(ap)
	if here, ok := f.local.(*net.TCPAddr); ok && here.Port == dst.Port && (here.IP.Equal(dst.IP) || dst.IP.IsUnspecified()) {
		return errors.New("TCP upstream points to the same listener")
	}
	if f.IsLoop != nil && f.IsLoop(dst) {
		return errors.New("TCP upstream points to a local gateway listener")
	}
	return nil
}

func (f *flow) forward(client net.Conn, target *Target) {
	if target == nil || f.ctx.Err() != nil || client.SetDeadline(time.Time{}) != nil {
		return
	}
	var config *tls.Config
	if target.TLS {
		var err error
		config, err = f.upstreamTLS(target)
		if err != nil {
			return
		}
	}
	const timeout = 5 * time.Second
	dialer := net.Dialer{Timeout: timeout, ControlContext: f.checkEndpoint}
	socket, err := dialer.DialContext(f.ctx, "tcp", target.Address)
	if err != nil {
		return
	}
	defer socket.Close()
	stop := context.AfterFunc(f.ctx, func() { socket.Close() })
	defer stop()
	if socket.SetDeadline(time.Now().Add(timeout)) != nil {
		return
	}
	if err = tlsfallback.WriteProxyHeader(socket, target.Proxy, client.RemoteAddr(), client.LocalAddr()); err != nil {
		return
	}
	var upstream net.Conn = socket
	if config != nil {
		secure := tls.Client(socket, config)
		if secure.HandshakeContext(f.ctx) != nil {
			return
		}
		upstream = secure
	}
	if upstream.SetDeadline(time.Time{}) != nil {
		return
	}
	relay(client, upstream)
}

// EOF is directional. Forward FIN (or TLS close_notify) while allowing the
// peer to send the final response. An error must unblock the opposite copy.
func relay(a, b net.Conn) {
	done := make(chan error, 2)
	copyTo := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			err = closeWrite(dst)
		}
		done <- err
	}
	go copyTo(a, b)
	go copyTo(b, a)
	until := time.Now()
	if err := <-done; err == nil {
		until = time.Now().Add(30 * time.Second)
	}
	a.SetDeadline(until)
	b.SetDeadline(until)
	<-done
}
