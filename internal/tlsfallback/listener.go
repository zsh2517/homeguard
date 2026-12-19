// Package tlsfallback routes unknown SNI names before the HTTP server
// terminates TLS. The original TLS stream is never re-encoded.
package tlsfallback

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"
)

type Router interface {
	HTTPSFallbackEnabled() bool
	HTTPSFallback(sni string) (address, protocol string)
}

const (
	helloTimeout  = 5 * time.Second
	maxInspecting = 256
	// Bound replay memory even for a ClientHello split into many tiny records.
	maxHelloBytes = 512 << 10
)

type accepted struct {
	conn net.Conn
	err  error
}

type listener struct {
	net.Listener
	router Router
	ctx    context.Context
	cancel context.CancelFunc
	ready  chan accepted
}

// Wrap hands local connections back to ServeTLS so the usual certificate,
// HTTP/2, SNI/Host and authentication checks remain in force.
func Wrap(in net.Listener, router Router) net.Listener {
	if router == nil {
		return in
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &listener{in, router, ctx, cancel, make(chan accepted)}
	go l.run()
	return l
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case a := <-l.ready:
		return a.conn, a.err
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.cancel()
	return l.Listener.Close()
}

func (l *listener) local(c net.Conn, err error) {
	select {
	case l.ready <- accepted{c, err}:
	case <-l.ctx.Done():
		if c != nil {
			c.Close()
		}
	}
}

func (l *listener) run() {
	// Never read a ClientHello serially in Accept. A slow client would
	// otherwise prevent every other site on this listener from connecting.
	slots := make(chan struct{}, maxInspecting)
	for l.ctx.Err() == nil {
		c, err := l.Listener.Accept()
		if err != nil {
			l.local(nil, err)
			continue
		}
		if !l.router.HTTPSFallbackEnabled() {
			l.local(c, nil)
			continue
		}
		select {
		case slots <- struct{}{}:
			go l.route(c, slots)
		case <-l.ctx.Done():
			c.Close()
			return
		}
	}
}

// The standard library handles record fragmentation and ClientHello parsing.
// Stop in GetConfigForClient before certificate selection. Discard any alerts
// from this read-only probe; only the selected endpoint may write to the peer.
type peekConn struct {
	net.Conn
	r io.Reader
}

func (c *peekConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *peekConn) Write(p []byte) (int, error) { return len(p), nil }

type replayConn struct {
	net.Conn
	prefix *bytes.Buffer
}

func (c *replayConn) Read(p []byte) (int, error) {
	if c.prefix != nil {
		if c.prefix.Len() != 0 {
			return c.prefix.Read(p)
		}
		c.prefix = nil
	}
	return c.Conn.Read(p)
}

var errCaptured = errors.New("ClientHello captured")

func (l *listener) route(c net.Conn, slots <-chan struct{}) {
	stopClose := context.AfterFunc(l.ctx, func() { c.Close() })
	prefix := new(bytes.Buffer)
	reader := io.TeeReader(io.LimitReader(c, maxHelloBytes), prefix)
	var name string
	server := tls.Server(&peekConn{c, reader}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name = hello.ServerName
			return nil, errCaptured
		},
	})
	c.SetReadDeadline(time.Now().Add(helloTimeout))
	err := server.Handshake()
	<-slots
	if !stopClose() || !errors.Is(err, errCaptured) || c.SetReadDeadline(time.Time{}) != nil {
		c.Close()
		return
	}
	if name != "" {
		if target, proto := l.router.HTTPSFallback(name); target != "" {
			l.tunnel(c, prefix, target, proto)
			return
		}
	}
	l.local(&replayConn{c, prefix}, nil)
}

func (l *listener) tunnel(client net.Conn, prefix *bytes.Buffer, target, proto string) {
	defer client.Close()
	dialer := net.Dialer{Timeout: 5 * time.Second}
	up, err := dialer.DialContext(l.ctx, "tcp", target)
	if err != nil {
		return
	}
	defer up.Close()
	if sameListener(l.Addr(), up) {
		return
	}
	stop := context.AfterFunc(l.ctx, func() { client.Close(); up.Close() })
	defer stop()
	up.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if writeProxyHeader(up, proto, client.RemoteAddr(), client.LocalAddr()) != nil {
		return
	}
	if _, err = prefix.WriteTo(up); err != nil {
		return
	}
	up.SetWriteDeadline(time.Time{})
	relay(client, up)
}

// Avoid reconnecting a passthrough socket to this same local listener,
// including via a hostname which resolves to the machine's own address.
func sameListener(local net.Addr, up net.Conn) bool {
	in, ok := local.(*net.TCPAddr)
	dest, okDest := up.RemoteAddr().(*net.TCPAddr)
	src, okSrc := up.LocalAddr().(*net.TCPAddr)
	if !ok || !okDest || in.Port != dest.Port {
		return false
	}
	return dest.IP.Equal(in.IP) || (in.IP.IsUnspecified() && okSrc && src.IP.Equal(dest.IP))
}

func relay(a, b net.Conn) {
	// Propagate FIN in one direction without throwing away the reply.
	done := make(chan error, 2)
	copyTo := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if tcp, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			err = tcp.CloseWrite()
		}
		done <- err
	}
	go copyTo(a, b)
	go copyTo(b, a)
	if err := <-done; err != nil {
		return
	}
	until := time.Now().Add(30 * time.Second)
	a.SetDeadline(until)
	b.SetDeadline(until)
	<-done
}
