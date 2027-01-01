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
	"sync"
	"time"

	"github.com/google/uuid"
	"homelab-gateway/internal/l4log"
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
	router  Router
	ctx     context.Context
	cancel  context.CancelFunc
	ready   chan accepted
	workers sync.WaitGroup
	record  func(l4log.Entry)
}

// Wrap hands local connections back to ServeTLS so the usual certificate,
// HTTP/2, SNI/Host and authentication checks remain in force.
func Wrap(in net.Listener, router Router) net.Listener {
	return WrapLogged(in, router, nil)
}

// Only an actual passthrough becomes a TCP log on the legacy website listener.
// Ordinary web traffic keeps its original website logging policy.
func WrapLogged(in net.Listener, router Router, record func(l4log.Entry)) net.Listener {
	if router == nil {
		return in
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &listener{Listener: in, router: router, ctx: ctx, cancel: cancel, ready: make(chan accepted), record: record}
	l.workers.Go(l.run)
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
	err := l.Listener.Close()
	l.workers.Wait()
	return err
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
			started := time.Now()
			l.workers.Go(func() { l.route(c, slots, started) })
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

func (l *listener) route(c net.Conn, slots <-chan struct{}, started time.Time) {
	stopClose := context.AfterFunc(l.ctx, func() { c.Close() })
	prefix := new(bytes.Buffer)
	reader := io.TeeReader(io.LimitReader(c, maxHelloBytes), prefix)
	var name string
	var offered []string
	server := tls.Server(&peekConn{c, reader}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name = hello.ServerName
			offered = hello.SupportedProtos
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
			l.tunnel(c, prefix, target, proto, l4log.Entry{
				Started: started, Stage: "tls", Protocol: "tls", SNI: name, OfferedALPN: offered,
				Listener: l.Addr().String(), Peer: c.RemoteAddr().String(), Source: c.RemoteAddr().String(),
				UploadBytes: int64(prefix.Len()), Result: "unmatched", Reason: "no_match",
			})
			return
		}
	}
	l.local(&replayConn{c, prefix}, nil)
}

func (l *listener) tunnel(client net.Conn, prefix *bytes.Buffer, target, proto string, entry l4log.Entry) {
	defer client.Close()
	if l.record != nil {
		entry = entry.Normalized()
		entry.ConnectionID = uuid.NewString()
		emit := func(event string) {
			entry.At = time.Now()
			entry.DurationUS = entry.At.Sub(entry.Started).Microseconds()
			entry.Seq++
			entry.Event = event
			l.record(entry)
		}
		emit("connect")
		entry.Upstream = target
		emit("fallback")
		defer func() {
			if l.ctx.Err() != nil && entry.Reason != "half_close" {
				entry.ClosedBy, entry.Result, entry.Reason = "gateway", "closed", "cancelled"
			}
			emit("close")
		}()
	}
	entry.ClosedBy, entry.Result, entry.Reason = "gateway", "error", "dial"
	dialer := net.Dialer{Timeout: 5 * time.Second}
	up, err := dialer.DialContext(l.ctx, "tcp", target)
	if err != nil {
		return
	}
	defer up.Close()
	if sameListener(l.Addr(), up) {
		entry.Reason = "loop"
		return
	}
	stop := context.AfterFunc(l.ctx, func() { client.Close(); up.Close() })
	defer stop()
	up.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if writeProxyHeader(up, proto, client.RemoteAddr(), client.LocalAddr()) != nil {
		entry.ClosedBy, entry.Reason = "upstream", "proxy_write"
		return
	}
	if _, err = prefix.WriteTo(up); err != nil {
		entry.ClosedBy, entry.Reason = "upstream", "write_error"
		return
	}
	up.SetWriteDeadline(time.Time{})
	relay(client, up, &entry)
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

// Count on the client socket. An upstream short write must not hide the
// final bytes already read from the client. The hello prefix is recorded
// separately before replay, so the reader counts only subsequent data.
type uploadReader struct {
	io.Reader
	count *int64
}

func (r uploadReader) Read(buf []byte) (int, error) {
	n, err := r.Reader.Read(buf)
	*r.count += int64(n)
	return n, err
}

func relay(a, b net.Conn, entry *l4log.Entry) {
	// Propagate FIN in one direction without throwing away the reply.
	done := make(chan error, 2)
	var first sync.Once
	copyTo := func(dst net.Conn, src io.Reader, by string) {
		n, err := io.Copy(dst, src)
		if by == "upstream" {
			entry.DownloadBytes += n
		}
		first.Do(func() {
			if err == nil {
				entry.ClosedBy, entry.Result, entry.Reason = by, "closed", "half_close"
			} else {
				entry.ClosedBy, entry.Result, entry.Reason = "unknown", "error", "io_error"
			}
		})
		if tcp, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			err = tcp.CloseWrite()
		}
		done <- err
	}
	var upload io.Reader = a
	if entry.ConnectionID != "" {
		upload = uploadReader{a, &entry.UploadBytes}
	}
	go copyTo(a, b, "upstream")
	go copyTo(b, upload, "client")
	err := <-done
	until := time.Now()
	if err == nil {
		until = until.Add(30 * time.Second)
	}
	a.SetDeadline(until)
	b.SetDeadline(until)
	<-done
}
