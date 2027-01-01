package l4

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

// A flow uses one immutable configuration for its lifetime. Only a successful
// Web handoff transfers ownership of the accepted socket to another server.
type flow struct {
	*Engine
	ctx       context.Context
	local     net.Addr
	handedOff bool
	certID    string
	trace     *observedConn
}

// Serve handles one accepted connection, including the full lifetime of a
// tunnel. The caller must dispatch connections concurrently.
func (e *Engine) Serve(ctx context.Context, c net.Conn) {
	f := flow{Engine: e, ctx: ctx, local: c.LocalAddr()}
	if e.Log != nil {
		f.trace = e.observe(ctx, c)
		c = f.trace
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer func() {
		stop()
		if !f.handedOff {
			c.Close()
			f.trace.finish()
		}
	}()
	l := &e.Listener
	if l.Disabled || ctx.Err() != nil {
		f.trace.end("gateway", "closed", "policy")
		return
	}
	in := c
	if l.Proxy != "" && trustedProxy(c.RemoteAddr(), l.Trusted) {
		if c.SetReadDeadline(f.deadline()) != nil {
			return
		}
		reader := bufio.NewReader(c)
		if f.SharedControl {
			// SELF gRPC may reconnect directly from a trusted loopback
			// address. Only a complete h2c preface may omit the header.
			prior, err := matchesPrefix(reader, []byte(h2Preface))
			if err != nil {
				f.trace.rejected("proxy", err, reader.Buffered() > 0, "invalid_proxy")
				return
			}
			if prior {
				f.trace.decision("tcp", "h2c", "matched", "web_handoff", "homeguard-http", nil)
				f.web(buffered(c, reader), nil, false)
				return
			}
		}
		var err error
		in, err = readProxy(c, reader, l.Proxy)
		if err != nil {
			f.trace.rejected("proxy", err, f.trace != nil && f.trace.up.Load() > 0, "invalid_proxy")
			return
		}
		if f.trace != nil {
			f.trace.entry.Source = in.RemoteAddr().String()
		}
	}
	if l.Direct != nil {
		if !e.SharedControl {
			f.trace.decision("tcp", "tcp", "direct", "forward", "", l.Direct)
			f.forward(in, l.Direct)
		} else {
			f.trace.end("gateway", "closed", "policy")
		}
		return
	}
	f.dispatch(in, nil, l.Rules, l.Unknown, l.Empty)
}

func (f *flow) deadline() time.Time {
	wait := f.Listener.WaitMS
	if wait <= 0 {
		wait = 3000
	}
	return time.Now().Add(time.Duration(wait) * time.Millisecond)
}

func (f *flow) web(c net.Conn, state *tls.ConnectionState, https bool) {
	if f.Web == nil || f.ctx.Err() != nil || c.SetDeadline(time.Time{}) != nil {
		f.trace.end("gateway", "error", "web_handoff")
		return
	}
	if state != nil {
		c = &Decrypted{Conn: c, State: *state, Certificate: f.certID, trace: f.trace}
	}
	f.handedOff = true
	f.trace.handoff()
	f.Web(c, state, https)
}

// dispatch is called on the raw stream and at most once more on decrypted
// application data. Each stage has its own deadline and byte accounting.
func (f *flow) dispatch(c net.Conn, state *tls.ConnectionState, rules []Rule, unknown, empty *Target) {
	if c.SetReadDeadline(f.deadline()) != nil {
		return
	}
	input := bufio.NewReaderSize(c, 4096)
	stage := "tcp"
	var negotiated []string
	if state != nil {
		stage = "inner"
		if state.NegotiatedProtocol != "" {
			negotiated = []string{state.NegotiatedProtocol}
		}
	}
	// Only a timeout with zero application bytes counts as an empty stream.
	// EOF, malformed data and a stalled, partial prefix are terminal.
	readFailure := func(err error) {
		if input.Buffered() == 0 && isTimeout(err) {
			if empty == nil {
				empty = unknown
			}
			f.trace.miss(stage, "empty_timeout", empty)
			f.forward(c, empty)
			return
		}
		f.trace.rejected(stage, err, input.Buffered() > 0, "invalid_prefix")
	}
	// Only the outer stage needs to distinguish a ClientHello. After a
	// handshake even the absence of ALPN can select a server-first route
	// without waiting for application bytes.
	if state == nil {
		first, err := input.Peek(1)
		if err != nil {
			readFailure(err)
			return
		}
		if first[0] == 22 {
			f.clientHello(buffered(c, input))
			return
		}
		// The co-located control listener also speaks HTTP/2 prior
		// knowledge (gRPC), even before a node has its first snapshot.
		if f.SharedControl {
			ok, err := looksHTTP(input)
			if err != nil {
				readFailure(err)
				return
			}
			if ok {
				f.trace.decision("tcp", "http", "matched", "web_handoff", "homeguard-http", nil)
				f.web(buffered(c, input), nil, false)
				return
			}
		}
	}
	for i := range rules {
		r := &rules[i]
		if r.Disabled || !matchesALPN(r.ALPN, negotiated) {
			continue
		}
		var match bool
		var err error
		switch r.Action {
		case "homeguard-http":
			match, err = matchFeature(input, Feature{Kind: "http"}, negotiated)
		case "forward":
			if r.Feature == "" {
				match = true
			} else if feature, ok := f.Features[r.Feature]; ok && !feature.Disabled {
				match, err = matchFeature(input, feature, negotiated)
			}
		default:
			f.trace.end("gateway", "invalid", "policy")
			return // invalid stage, including a recursive TLS rule
		}
		if err != nil {
			readFailure(err)
			return
		}
		if !match {
			continue
		}
		f.trace.selected(stage, r, i, f.Features)
		stream := buffered(c, input)
		if r.Action == "homeguard-http" {
			f.web(stream, state, false)
		} else {
			f.forward(stream, r.Target)
		}
		return
	}
	// An unclaimed ALPN alone does not count as an application byte.
	if input.Buffered() == 0 {
		if _, err := input.Peek(1); err != nil {
			readFailure(err)
			return
		}
	}
	f.trace.miss(stage, "no_match", unknown)
	f.forward(buffered(c, input), unknown)
}

func matchesALPN(want, protos []string) bool {
	if len(want) == 0 {
		return true
	}
	if len(protos) == 0 {
		return slices.Contains(want, "-")
	}
	for _, p := range protos {
		if p != "-" && slices.Contains(want, p) {
			return true
		}
	}
	return false
}

// A prefix mismatch is conclusive as soon as the first different byte
// arrives. Do not wait for the entire prefix, or give a fragmented match to
// a later, less specific rule. Peek never consumes bytes.
func matchesPrefix(input *bufio.Reader, prefix []byte) (bool, error) {
	if len(prefix) == 0 {
		return false, errors.New("empty TCP feature")
	}
	for n := 0; n < len(prefix); {
		want := min(len(prefix), max(n+1, input.Buffered()))
		p, err := input.Peek(want)
		if err != nil {
			return false, err
		}
		if !bytes.Equal(p[n:], prefix[n:want]) {
			return false, nil
		}
		n = want
	}
	return true, nil
}

func matchFeature(input *bufio.Reader, feature Feature, negotiated []string) (bool, error) {
	switch feature.Kind {
	case "http":
		if len(negotiated) > 0 {
			return negotiated[0] == "h2" || negotiated[0] == "http/1.1", nil
		}
		return looksHTTP(input)
	case "socks5":
		if len(negotiated) > 0 && negotiated[0] != "socks5" {
			return false, nil
		}
		p, err := input.Peek(1)
		if err != nil || p[0] != 5 {
			return false, err
		}
		p, err = input.Peek(2)
		if err != nil {
			return false, err
		}
		if p[1] == 0 {
			return false, errors.New("empty SOCKS5 greeting")
		}
		_, err = input.Peek(int(p[1]) + 2)
		return err == nil, err
	case "hex":
		prefix, err := hex.DecodeString(feature.Value)
		if err != nil {
			return false, err
		}
		return matchesPrefix(input, prefix)
	case "text":
		return matchesPrefix(input, []byte(feature.Value))
	default:
		return false, errors.New("unsupported TCP feature")
	}
}

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

var httpPrefixes = []string{
	"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "PATCH ", "CONNECT ", "OPTIONS ", "TRACE ",
	"PROPFIND ", "PROPPATCH ", "MKCOL ", "COPY ", "MOVE ", "LOCK ", "UNLOCK ", "REPORT ",
	"MKCALENDAR ", "ACL ", "SEARCH ", "CHECKOUT ", "MERGE ", "VERSION-CONTROL ", "CHECKIN ",
	"UNBIND ", "BIND ", "REBIND ", "LINK ", "UNLINK ", "PURGE ", "NOTIFY ", "SUBSCRIBE ", "UNSUBSCRIBE ",
	h2Preface,
}

// HTTPPrefixes lists the exact prefaces reserved on shared control sockets.
func HTTPPrefixes() []string { return slices.Clone(httpPrefixes) }

func looksHTTP(input *bufio.Reader) (bool, error) {
	for _, prefix := range httpPrefixes {
		if ok, err := matchesPrefix(input, []byte(prefix)); ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

// The probe passes a bounded stream through Go's TLS parser. The parser can
// read across several records and emit alerts, but the latter must never
// reach the client before one rule has committed to the connection.
type helloProbe struct {
	net.Conn
	reader io.Reader
}

func (p *helloProbe) Read(b []byte) (int, error)  { return p.reader.Read(b) }
func (p *helloProbe) Write(b []byte) (int, error) { return len(b), nil }

func (f *flow) clientHello(c net.Conn) {
	const maxHello = 512 << 10
	var prefix bytes.Buffer
	var sni string
	var offered []string
	captured := errors.New("ClientHello captured")
	p := &helloProbe{Conn: c, reader: io.TeeReader(io.LimitReader(c, maxHello), &prefix)}
	probe := tls.Server(p, &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		sni = strings.ToLower(strings.TrimSuffix(info.ServerName, "."))
		offered = info.SupportedProtos
		return nil, captured
	}})
	if err := probe.Handshake(); !errors.Is(err, captured) || (sni != "" && !ValidName(sni)) {
		f.trace.rejected("tls", err, true, "invalid_handshake")
		return
	}
	f.trace.hello(sni, offered)
	raw := &replayConn{Conn: c, prefix: prefix.Bytes()}
	l := &f.Listener
	reserved := sni != "" && f.Reserved != nil && f.Reserved(sni)
	web := false
	for i := range l.TLS {
		rule := &l.TLS[i]
		if rule.Disabled {
			continue
		}
		if rule.Action == "homeguard-https" {
			web = true
			if reserved || (sni != "" && f.Owns != nil && f.Owns(sni)) {
				f.trace.selected("tls", rule, i, f.Features)
				f.web(raw, nil, true)
				return
			}
			continue
		}
		if reserved || !matchesSNI(rule.SNI, sni) || !matchesALPN(rule.ALPN, offered) {
			continue
		}
		f.trace.selected("tls", rule, i, f.Features)
		switch rule.Action {
		case "forward":
			f.passthrough(raw, rule.Target)
		case "terminate":
			f.terminate(raw, rule, sni)
		}
		return
	}
	if reserved {
		f.trace.end("gateway", "closed", "policy")
		return
	}
	target := l.TLSFallback
	reason := "no_match"
	if sni == "" {
		reason = "no_sni"
		target = l.NoSNI
		if target == nil && web {
			f.trace.decision("tls", "tls", "unmatched", "no_sni", "", nil)
			if f.trace != nil {
				f.trace.entry.Rule = "homeguard-https"
				f.trace.emit("fallback", "matched", "web_handoff")
			}
			f.web(raw, nil, true)
			return
		}
	}
	f.trace.miss("tls", reason, target)
	f.passthrough(raw, target)
}

func matchesSNI(pattern, name string) bool {
	switch pattern {
	case "":
		return true
	case "-":
		return name == ""
	}
	pattern = strings.ToLower(strings.TrimSuffix(pattern, "."))
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		left, right, found := strings.Cut(name, ".")
		return found && left != "" && right == suffix
	}
	return pattern == name
}

func (f *flow) passthrough(c net.Conn, target *Target) {
	if target == nil || target.TLS {
		return
	}
	f.forward(c, target)
}

func (f *flow) terminate(c net.Conn, r *Rule, sni string) {
	cert, err := f.identity(r.Certificate, sni)
	if err != nil {
		f.trace.end("gateway", "error", "certificate")
		return
	}
	downstream := tls.Server(c, &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: r.Negotiate,
		MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
	})
	if downstream.SetDeadline(f.deadline()) != nil {
		return
	}
	if err := downstream.HandshakeContext(f.ctx); err != nil {
		f.trace.handshakeError("client", err)
		return
	}
	if downstream.SetDeadline(time.Time{}) != nil {
		return
	}
	state := downstream.ConnectionState()
	if f.trace != nil {
		f.trace.entry.ALPN = state.NegotiatedProtocol
	}
	if r.Target != nil {
		proto := state.NegotiatedProtocol
		if proto == "" {
			proto = "tcp"
		}
		f.trace.decision("inner", proto, "direct", "forward", r.Name, r.Target)
		f.forward(downstream, r.Target)
		return
	}
	f.certID = r.Certificate
	f.dispatch(downstream, &state, r.Inner, r.Unknown, r.Empty)
}
