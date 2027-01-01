package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"homelab-gateway/internal/l4"
	"homelab-gateway/internal/l4log"
	"homelab-gateway/internal/nodelink"
)

// webQueue lets net/http keep its normal connection and HTTP/2 lifecycle even
// when the TCP listener has handed off a buffered or already decrypted stream.
type webQueue struct {
	addr     net.Addr
	incoming chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func newWebQueue(addr net.Addr) *webQueue {
	return &webQueue{addr: addr, incoming: make(chan net.Conn), closed: make(chan struct{})}
}
func (q *webQueue) Addr() net.Addr { return q.addr }
func (q *webQueue) Accept() (net.Conn, error) {
	select {
	case c := <-q.incoming:
		return c, nil
	case <-q.closed:
		return nil, net.ErrClosed
	}
}
func (q *webQueue) Close() error { q.once.Do(func() { close(q.closed) }); return nil }
func (q *webQueue) deliver(c net.Conn) {
	select {
	case q.incoming <- c:
	case <-q.closed:
		c.Close()
	}
}

type multiplexedSocket struct {
	net.Listener
	kind   string
	engine *l4.Engine
}

type l4Manager struct {
	ctx         context.Context
	client      *nodelink.Client
	policy      l4.Policy
	web, shared *webQueue
	server      *http.Server
	tls         *tls.Config
	fail        func(error)
	record      func(l4log.Entry)
	acceptors   sync.WaitGroup
	flows       sync.WaitGroup

	mu      sync.RWMutex
	plan    *l4.Plan
	sockets map[string]*multiplexedSocket
	base    []net.Addr
	closed  bool
}

// Save the original bound sockets for SELF and the loop guard. Only opt-in
// sockets move to the multiplexer. Other listeners keep their original server.
func startL4(ctx context.Context, p l4.Policy, client *nodelink.Client, handler http.Handler, ls boundListeners, fail func(error), record func(l4log.Entry)) *l4Manager {
	m := &l4Manager{ctx: ctx, policy: p, client: client, sockets: make(map[string]*multiplexedSocket), fail: fail, record: record}
	for _, l := range ls {
		if l != nil {
			m.base = append(m.base, l.Addr())
		}
	}
	m.web = newWebQueue(m.base[0])
	m.tls = client.EnableTLS()
	m.tls.NextProtos = []string{"h2", "http/1.1"}
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	protos.SetUnencryptedHTTP2(true)
	m.server = &http.Server{Handler: nodelink.RestoreTLS(handler), Protocols: protos, ConnContext: nodelink.WebConnContext, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 90 * time.Second}
	go func() {
		if err := m.server.Serve(m.web); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			fail(err)
		}
	}()
	m.mu.Lock()
	defer m.mu.Unlock()
	i := 0
	if p.Control != "" && p.Control != p.HTTP {
		i++
	}
	if p.MoreHTTP && ls[i] != nil {
		raw := ls[i]
		ls[i] = nil
		if p.Control == p.HTTP {
			m.shared = newWebQueue(raw.Addr())
			ls[i] = m.shared
		}
		m.add(p.HTTP, "http", raw)
	}
	if p.MoreHTTPS && ls[i+1] != nil {
		m.add(p.HTTPS, "https", ls[i+1])
		ls[i+1] = nil
	}
	client.ConfigureL4(p, m.apply)
	return m
}

func (m *l4Manager) add(addr, kind string, l net.Listener) {
	sock := &multiplexedSocket{Listener: l, kind: kind}
	m.sockets[addr] = sock
	log.Printf("TCP gateway listening on %s (%s)", l.Addr(), kind)
	m.acceptors.Go(func() {
		delay := 5 * time.Millisecond
		for {
			c, err := sock.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || m.ctx.Err() != nil {
					return
				}
				if ne, ok := err.(net.Error); ok && ne.Temporary() {
					log.Printf("gateway accept %s: %v (retry in %v)", addr, err, delay)
					select {
					case <-m.ctx.Done():
						return
					case <-time.After(delay):
						delay = min(2*delay, time.Second)
						continue
					}
				}
				m.fail(fmt.Errorf("gateway accept %s: %w", addr, err))
				return
			}
			delay = 5 * time.Millisecond
			m.mu.RLock()
			engine, plan := sock.engine, m.plan
			active := m.sockets[addr] == sock
			m.mu.RUnlock()
			if !active {
				c.Close()
				continue
			}
			if engine != nil {
				if !m.client.L4Ready(plan) {
					c.Close()
					continue
				}
				m.flows.Go(func() { engine.Serve(m.ctx, c) })
			} else if kind == "http" {
				// The first SELF snapshot arrives over this very socket.
				if m.shared != nil {
					m.shared.deliver(c)
				} else {
					m.web.deliver(c)
				}
			} else if kind == "https" {
				m.web.deliver(tls.Server(c, m.tls))
			} else {
				c.Close()
			}
		}
	})
}

// Called under the client's publication lock. Do not call back into the client
// until a connection is accepted. Revocation closes listening sockets only.
func (m *l4Manager) apply(plan *l4.Plan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	m.plan = plan
	desired := map[string]l4.Listener{}
	if plan != nil {
		for _, l := range plan.Config.Listeners {
			if !l.Disabled && m.policy.Extended(l.Kind) {
				desired[l.Address] = l
			}
		}
	}
	for addr, s := range m.sockets {
		s.engine = nil
		if _, ok := desired[addr]; !ok && s.kind == "extra" {
			s.Close()
			delete(m.sockets, addr)
		}
	}
	var failures []error
	for addr, l := range desired {
		s := m.sockets[addr]
		if s == nil {
			if l.Kind != "extra" {
				failures = append(failures, fmt.Errorf("本地监听不可用 %s", addr))
				continue
			}
			next, err := net.Listen("tcp", addr)
			if err != nil {
				failures = append(failures, err)
				continue
			}
			m.add(addr, "extra", next)
			s = m.sockets[addr]
		}
		shared := m.shared != nil && s.kind == "http"
		s.engine = &l4.Engine{Listener: l, Features: plan.Features, Certificates: plan.Certificates, Trust: plan.Trust, Log: m.record,
			Owns: m.client.OwnsSNI, Reserved: m.client.ReservedSNI, IsLoop: m.isLoop, SharedControl: shared,
			Web: func(c net.Conn, state *tls.ConnectionState, https bool) {
				if https {
					c = tls.Server(c, m.tls)
				} else if shared && state == nil {
					m.shared.deliver(c)
					return
				}
				m.web.deliver(c)
			},
		}
	}
	return errors.Join(failures...)
}

func (m *l4Manager) isLoop(addr net.Addr) bool {
	dst, ok := addr.(*net.TCPAddr)
	if !ok {
		return true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	match := func(a net.Addr) bool {
		local, ok := a.(*net.TCPAddr)
		if !ok || local.Port != dst.Port {
			return false
		}
		if dst.IP.IsUnspecified() || local.IP.Equal(dst.IP) {
			return true
		}
		if !local.IP.IsUnspecified() {
			return false
		}
		if dst.IP.IsLoopback() {
			return true
		}
		list, err := net.InterfaceAddrs()
		if err != nil {
			return true
		}
		for _, a := range list {
			if ip, ok := a.(*net.IPNet); ok && ip.IP.Equal(dst.IP) {
				return true
			}
		}
		return false
	}
	for _, a := range m.base {
		if match(a) {
			return true
		}
	}
	for _, s := range m.sockets {
		if s.kind == "extra" && match(s.Addr()) {
			return true
		}
	}
	return false
}

func (m *l4Manager) close() {
	m.mu.Lock()
	m.closed = true
	for _, s := range m.sockets {
		s.Close()
	}
	m.sockets = nil
	m.plan = nil
	m.mu.Unlock()
	if m.shared != nil {
		m.shared.Close()
	}
	m.web.Close()
	m.acceptors.Wait()
	m.flows.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if m.server.Shutdown(ctx) != nil {
		m.server.Close()
	}
}
