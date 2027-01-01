package l4

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"homelab-gateway/internal/l4log"
)

// Observe the accepted TCP socket below PROXY, replay buffers and TLS. Reading
// back a saved prefix or handling a decrypted request must not count it twice.
// Only the dispatcher writes entry until it transfers ownership to Web.
type observedConn struct {
	net.Conn
	ctx                    context.Context
	log                    func(l4log.Entry)
	entry                  l4log.Entry
	up, down               atomic.Int64
	first                  atomic.Pointer[ending]
	web, closed, abortRead atomic.Bool
	finished               sync.Once
}

type ending struct{ by, result, reason string }

// A TLS close_notify is a successful TCP read and an EOF only at the
// application boundary. Observe it without changing the underlying TLS type.
func (d *Decrypted) Read(p []byte) (int, error) {
	n, err := d.Conn.Read(p)
	if err == io.EOF {
		d.trace.end("client", "closed", "eof")
	}
	return n, err
}
func (d *Decrypted) CloseWrite() error { return closeWrite(d.Conn) }

func (e *Engine) observe(ctx context.Context, c net.Conn) *observedConn {
	peer, addr := c.RemoteAddr().String(), e.Listener.Address
	if addr == "" {
		addr = c.LocalAddr().String()
	}
	return &observedConn{Conn: c, ctx: ctx, log: e.Log, entry: l4log.Entry{
		Started: time.Now(), ConnectionID: uuid.NewString(), Peer: peer, Source: peer,
		Listener: addr, Stage: "tcp", Protocol: "tcp",
	}}
}

func (c *observedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.up.Add(int64(n))
	if err != nil && c.web.Load() && !(c.abortRead.Load() && isTimeout(err)) {
		c.webError(err, "read_error")
	}
	return n, err
}

func (c *observedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.down.Add(int64(n))
	if err != nil && c.web.Load() {
		c.webError(err, "write_error")
	}
	return n, err
}

// net/http cancels speculative background reads with a deadline in the past.
// This is not an idle timeout or a client disconnect.
func (c *observedConn) SetReadDeadline(t time.Time) error {
	c.abortRead.Store(!t.IsZero() && t.Before(time.Now()))
	return c.Conn.SetReadDeadline(t)
}
func (c *observedConn) CloseWrite() error { return closeWrite(c.Conn) }
func (c *observedConn) Close() error {
	err := c.Conn.Close()
	c.closed.Store(true)
	if c.web.Load() {
		c.finish()
	}
	return err
}

func (c *observedConn) handoff() {
	if c == nil {
		return
	}
	c.entry.Stage = "web"
	c.web.Store(true)
	if c.closed.Load() { // cancellation raced with the handoff
		c.finish()
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *observedConn) webError(err error, reason string) {
	switch {
	case errors.Is(err, net.ErrClosed):
		// Closing the socket locally interrupts pending reads and writes.
	case errors.Is(err, io.EOF):
		c.end("client", "closed", "eof")
	case isTimeout(err):
		c.end("gateway", "error", "timeout")
	default:
		c.end("client", "error", reason)
	}
}

// Never log peer-controlled payloads, error strings, keys or certificate data.
// Keep the first observed end, even if relaying FIN triggers another EOF.
func (c *observedConn) end(by, result, reason string) {
	if c == nil || c.first.Load() != nil {
		return
	}
	if c.ctx.Err() != nil {
		by, result, reason = "gateway", "closed", "cancelled"
	}
	c.first.CompareAndSwap(nil, &ending{by, result, reason})
}

func (c *observedConn) emit(event, result, reason string) {
	c.entry.Seq++
	row := c.entry.Normalized()
	row.At, row.Event, row.Result, row.Reason = time.Now(), event, result, reason
	row.UploadBytes, row.DownloadBytes = c.up.Load(), c.down.Load()
	row.DurationUS = row.At.Sub(row.Started).Microseconds()
	c.log(row)
}

func (c *observedConn) finish() {
	if c == nil {
		return
	}
	c.finished.Do(func() {
		if c.web.Load() {
			c.end("unknown", "closed", "web_closed")
		} else {
			c.end("gateway", "error", "io_error")
		}
		cause := c.first.Load()
		if c.entry.Seq == 0 {
			c.emit("connect", cause.result, cause.reason)
		}
		c.entry.ClosedBy = cause.by
		c.emit("close", cause.result, cause.reason)
	})
}

func (c *observedConn) decision(stage, proto, result, reason, rule string, target *Target) {
	if c == nil {
		return
	}
	if stage == "inner" && result == "direct" && rule == "" {
		rule = c.entry.Rule
	}
	c.entry.Stage, c.entry.Protocol = stage, proto
	c.entry.Rule, c.entry.Upstream = rule, ""
	if target != nil {
		c.entry.Upstream = target.Address
	}
	event := "connect"
	if c.entry.Seq > 0 {
		event = "detected"
	}
	c.emit(event, result, reason)
}

func (c *observedConn) hello(name string, offered []string) {
	if c != nil {
		c.entry.Stage, c.entry.Protocol = "tls", "tls"
		c.entry.SNI, c.entry.OfferedALPN = strings.Clone(name), offered
		c.entry = c.entry.Normalized()
		for i, p := range c.entry.OfferedALPN {
			c.entry.OfferedALPN[i] = strings.Clone(p)
		}
	}
}

func (c *observedConn) selected(stage string, r *Rule, i int, features map[string]Feature) {
	if c == nil {
		return
	}
	rule := r.Name
	if rule == "" {
		rule = fmt.Sprintf("%s #%d", strings.ToUpper(stage), i+1)
	}
	proto, reason := protocol(stage), r.Action
	switch r.Action {
	case "homeguard-http":
		proto, reason = "http", "web_handoff"
	case "homeguard-https":
		proto, reason = "https", "web_handoff"
	case "forward":
		if stage == "tls" {
			reason = "passthrough"
		} else if f, ok := features[r.Feature]; ok {
			proto = f.ID
			if f.Kind == "text" || f.Kind == "hex" {
				proto = f.Name
			}
			if proto == "" {
				proto = r.Feature
			}
		} else if c.entry.ALPN != "" {
			proto = c.entry.ALPN
		}
	}
	c.decision(stage, proto, "matched", reason, rule, r.Target)
}

func protocol(stage string) string {
	if stage == "tls" || stage == "proxy" {
		return stage
	}
	return "tcp"
}

func (c *observedConn) miss(stage, reason string, target *Target) {
	if c == nil {
		return
	}
	result, proto := "unmatched", protocol(stage)
	if reason == "empty_timeout" {
		result = "empty"
	}
	if stage == "inner" && c.entry.ALPN != "" {
		proto = c.entry.ALPN
	}
	c.decision(stage, proto, result, reason, "", nil)
	if target != nil {
		c.entry.Upstream = target.Address
	} else {
		reason = "no_route"
		c.end("gateway", result, reason)
	}
	c.emit("fallback", result, reason)
}

// Before routing there is no upstream. A partial prefix never turns into an
// empty fallback and an immediate EOF is distinct from both.
func (c *observedConn) rejected(stage string, err error, partial bool, invalid string) {
	if c == nil {
		return
	}
	by, result, reason := "gateway", "invalid", invalid
	var ne net.Error
	switch {
	case c.ctx.Err() != nil:
		result, reason = "closed", "cancelled"
	case errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) && partial:
		by, result, reason = "client", "incomplete", "incomplete"
	case errors.Is(err, io.EOF):
		by, result, reason = "client", "closed", "eof"
	case isTimeout(err):
		result, reason = "incomplete", "timeout"
	case errors.As(err, &ne):
		by, result, reason = "client", "error", "read_error"
	}
	c.end(by, result, reason)
	c.decision(stage, protocol(stage), result, reason, "", nil)
}

func (c *observedConn) handshakeError(side string, err error) {
	if c == nil {
		return
	}
	var op *net.OpError
	switch {
	case isTimeout(err):
		c.end("gateway", "error", "timeout")
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		c.end(side, "incomplete", "incomplete")
	case errors.As(err, &op) && (op.Op == "read" || op.Op == "write"):
		c.end(side, "error", op.Op+"_error")
	default:
		by, reason := "gateway", "tls_handshake"
		if side == "upstream" {
			reason = "upstream_tls"
		}
		if op != nil && op.Op == "remote error" {
			by = side
		}
		c.end(by, "error", reason)
	}
}

// Preserve direct TCP's zero-copy response path. The returned length is the
// number of bytes successfully written to the client. Uploads must always
// count reads, including the final buffer if an upstream write fails.
func (c *observedConn) copyTo(dst, src net.Conn) error {
	if c != nil && dst == c {
		n, err := io.Copy(c.Conn, src)
		c.down.Add(n)
		return err
	}
	_, err := io.Copy(dst, src)
	return err
}

func (c *observedConn) copyEnd(src string, err error) {
	if c == nil || c.first.Load() != nil {
		return
	}
	if err == nil {
		c.end(src, "closed", "half_close")
		return
	}
	if isTimeout(err) {
		c.end("gateway", "error", "timeout")
		return
	}
	dst := "client"
	if src == "client" {
		dst = "upstream"
	}
	// io.Copy may wrap the actual socket error with a generic readfrom
	// operation. Do not infer which peer reset a connection from direction
	// alone if the kernel does not report the failing read/write.
	var op *net.OpError
	for errors.As(err, &op) {
		switch op.Op {
		case "read":
			c.end(src, "error", "read_error")
			return
		case "write":
			c.end(dst, "error", "write_error")
			return
		}
		err = op.Err
	}
	c.end("unknown", "error", "io_error")
}
