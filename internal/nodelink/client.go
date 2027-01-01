package nodelink

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"homelab-gateway/internal/clientip"
	"homelab-gateway/internal/l4"
	"homelab-gateway/internal/store"
)

var errLease = errors.New("node configuration is not available")

type localState struct {
	l4         *l4.Plan
	rejected   bool
	fallback   store.NodeFallback
	certs      map[string]*tls.Certificate
	forced     map[int64]bool
	challenges map[challengeKey]httpChallenge
	routes     map[string]store.Site
	keys       map[int64]string
	auth       json.RawMessage
	proxy      clientip.Policy
}

type Client struct {
	policy           *l4.Policy
	applyL4          func(*l4.Plan) error
	controlHost      string
	tlsEnabled       bool
	conn             *grpc.ClientConn
	token            string
	mu               sync.RWMutex
	state            *localState
	until            time.Time
	session          string
	changed          chan struct{}
	build            Build
	upgradeTransport bool
	permissions      LocalPermissions
	install          func(context.Context, Upgrade, io.Reader) error
	restart          func()
	upgradeMu        sync.Mutex
}

// ReserveControlHost is set before Run on a combined controller/gateway.
// The canonical issuer stays out of fallback even after a domain edit.
func (c *Client) ReserveControlHost(host string) {
	c.controlHost = cleanHost(host)
}

func NewClient(origin, token string, authority ...string) (*Client, error) {
	return newClient(origin, token, nil, authority...)
}

// NewSelfClient dials the control socket already bound by this process.
// Never resolve the public hostname or depend on a certificate that the
// gateway still needs to obtain from this very connection.
func NewSelfClient(listener net.Listener, token string) (*Client, error) {
	addr := *listener.Addr().(*net.TCPAddr)
	if addr.IP.IsUnspecified() {
		if addr.IP.To4() != nil {
			addr.IP = net.IPv4(127, 0, 0, 1)
		} else {
			addr.IP = net.IPv6loopback
		}
	}
	origin := url.URL{Scheme: "http", Host: addr.String()}
	addr.Port = 0
	return newClient(origin.String(), token, &addr)
}

func newClient(origin, token string, local *net.TCPAddr, authority ...string) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || token == "" {
		return nil, errors.New("node connection requires an HTTP(S) control origin and a token")
	}
	port := u.Port()
	loopback := net.ParseIP(u.Hostname()).IsLoopback()
	var creds credentials.TransportCredentials
	if u.Scheme == "https" {
		creds = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
		if port == "" {
			port = "443"
		}
	} else {
		creds = insecure.NewCredentials()
		if port == "" {
			port = "80"
		}
	}
	options := []grpc.DialOption{grpc.WithTransportCredentials(creds), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessage), grpc.MaxCallSendMsgSize(maxMessage))}
	if local != nil {
		// A control listener bound to a specific LAN IP is local too.
		// Pin both ends of the connection to that address.
		dialer := &net.Dialer{LocalAddr: local}
		options = append(options, grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", target)
		}))
	} else if loopback && u.Scheme == "http" {
		options = append(options, grpc.WithNoProxy())
	}
	if len(authority) > 0 && authority[0] != "" {
		options = append(options, grpc.WithAuthority(authority[0]))
	}
	conn, err := grpc.NewClient("passthrough:///"+net.JoinHostPort(u.Hostname(), port), options...)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, token: token, changed: make(chan struct{}),
		upgradeTransport: local != nil || u.Scheme == "https" || loopback}, nil
}

func (c *Client) Valid() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state != nil && time.Now().Before(c.until)
}
func (c *Client) WaitReady(ctx context.Context) error {
	for {
		c.mu.RLock()
		ok := c.state != nil && time.Now().Before(c.until)
		changed := c.changed
		c.mu.RUnlock()
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

func (c *Client) Run(ctx context.Context) {
	defer c.conn.Close()
	delay := 250 * time.Millisecond
	for ctx.Err() == nil {
		started := time.Now()
		err := c.runStream(ctx)
		c.mu.Lock()
		// A lost connection may keep its last lease. Explicit denials cannot.
		switch status.Code(err) {
		case codes.PermissionDenied, codes.Unauthenticated, codes.AlreadyExists:
			c.clearStateLocked()
			c.until = time.Time{}
		default:
			if c.state != nil {
				time.AfterFunc(time.Until(c.until), c.releaseExpiredState)
			}
		}
		c.session = ""
		close(c.changed)
		c.changed = make(chan struct{})
		c.mu.Unlock()
		if ctx.Err() != nil {
			break
		}
		if time.Since(started) > lease {
			delay = 250 * time.Millisecond
		}
		log.Printf("node control stream disconnected (%s); retrying", status.Code(err))
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
		delay = min(delay*2, 5*time.Second)
	}
	c.mu.Lock()
	c.clearStateLocked()
	c.until = time.Time{}
	close(c.changed)
	c.changed = make(chan struct{})
	c.mu.Unlock()
}

// A disconnected gateway should not retain an expired snapshot (including
// keys) indefinitely. A reconnect may already have renewed the lease.
func (c *Client) releaseExpiredState() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !time.Now().Before(c.until) {
		c.clearStateLocked()
	}
}

func (c *Client) runStream(ctx context.Context) error {
	ctx = c.l4Metadata(ctx)
	ctx = metadata.AppendToOutgoingContext(ctx, "homeguard-http01", "true")
	if c.tlsEnabled && c.upgradeTransport {
		ctx = metadata.AppendToOutgoingContext(ctx, "homeguard-tls", "true")
	}
	ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.token))
	defer cancel()
	stream, err := c.conn.NewStream(c.upgradeMetadata(ctx), &serviceDescription.Streams[0], ServicePrefix+"Connect")
	if err != nil {
		return err
	}
	// A stream that is black-holed by a proxy must reconnect even if no new
	// application request arrives to discover its expired lease.
	timer := time.AfterFunc(lease, cancel)
	defer timer.Stop()
	var lastUpgrade string
	var restartRequested bool
	for seq := uint64(1); ; seq++ {
		var wire wrapperspb.BytesValue
		if err = stream.RecvMsg(&wire); err != nil {
			return err
		}
		var frame update
		err = json.Unmarshal(wire.Value, &frame)
		clear(wire.Value)
		if err != nil {
			return err
		}
		if frame.Seq != seq {
			return errors.New("invalid node control sequence")
		}
		if frame.Revoked {
			c.mu.Lock()
			c.clearStateLocked()
			c.session = ""
			c.until = time.Time{}
			close(c.changed)
			c.changed = make(chan struct{})
			c.mu.Unlock()
			if err = stream.SendMsg(wrapperspb.UInt64(seq)); err != nil {
				return err
			}
			// The controller closes the stream after observing the ACK.
			var end wrapperspb.BytesValue
			_ = stream.RecvMsg(&end)
			return status.Error(codes.Unauthenticated, "node revoked")
		}
		if seq == 1 && (frame.State == nil || frame.Session == "") {
			return errors.New("invalid initial node configuration")
		}
		until := frame.Deadline
		now := time.Now()
		if !until.After(now) {
			return errLease
		}
		if max := now.Add(lease); until.After(max) {
			until = max
		}
		var next *localState
		ack := seq
		if frame.State != nil {
			next, err = c.compileState(frame.State)
			if err != nil {
				return err
			}
			if frame.State.L4 != nil && next.rejected {
				ack |= rejectedL4
			}
		}
		c.mu.Lock()
		if next != nil {
			c.state = next
			if c.applyL4 != nil {
				if err = c.applyL4(next.l4); err != nil {
					log.Printf("node listener update: %v", err)
					if frame.State.L4 != nil {
						ack |= rejectedL4
					}
				}
			}
		}
		if seq == 1 {
			c.session = frame.Session
		}
		c.until = until
		proof := c.session
		close(c.changed)
		c.changed = make(chan struct{})
		c.mu.Unlock()
		if err = stream.SendMsg(wrapperspb.UInt64(ack)); err != nil {
			return err
		}
		timer.Reset(time.Until(until))
		if offer := frame.Upgrade; offer != nil && offer.ID != lastUpgrade && c.acceptUpgrade(*offer) {
			lastUpgrade = offer.ID
			go c.applyUpgrade(ctx, proof, *offer)
		}
		if frame.Restart != "" && !restartRequested && c.allowsRestart() {
			restartRequested = true
			log.Print("HomeGuard restart requested by the connected controller")
			go c.restart()
		}
	}
}

func compileSnapshot(w *snapshot) (*localState, error) {
	return (&Client{}).compileState(w)
}

func (c *Client) compileState(w *snapshot) (*localState, error) {
	defer clearPEM(w)
	if len(w.Authorization) == 0 {
		return nil, errors.New("missing authorization revision")
	}
	proxy, err := clientip.ParsePolicy(w.ProxyMode, w.ProxyRanges)
	if err != nil {
		return nil, err
	}
	s := &localState{routes: map[string]store.Site{}, keys: map[int64]string{}, auth: w.Authorization, proxy: proxy}
	if w.Fallback != nil {
		s.fallback = *w.Fallback
		if err := s.fallback.Normalize(); err != nil {
			return nil, err
		}
	}
	for _, row := range w.Routes {
		site := row.Site
		// Keep the disabled controller's names reserved so HTTP fallback
		// and TLS passthrough cannot send login traffic to another server.
		if !site.Enabled && !site.IsControl {
			continue
		}
		if err := site.PreparePathAllowlist(); err != nil {
			return nil, fmt.Errorf("invalid path allowlist for site %d: %w", site.ID, err)
		}
		if err := site.PrepareCachePolicy(); err != nil {
			return nil, fmt.Errorf("invalid cache policy for site %d: %w", site.ID, err)
		}
		site.ShowSiteNameOnError = row.ShowName
		for _, origin := range append([]string{site.PublicURL}, site.Aliases...) {
			u, err := url.Parse(origin)
			if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return nil, errors.New("invalid site origin in node snapshot")
			}
			domain := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			if _, ok := s.routes[domain]; ok {
				return nil, fmt.Errorf("duplicate domain in node snapshot: %s", domain)
			}
			entry := site
			entry.Domain = domain
			entry.PublicURL = origin
			s.routes[domain] = entry
		}
		if row.Key != "" {
			s.keys[site.ID] = row.Key
		}
	}
	if err := s.installCertificates(w); err != nil {
		return nil, err
	}
	if w.L4 == nil && c.policy != nil {
		// An older controller still supplies the website and legacy fallbacks.
		w.L4 = &store.L4Snapshot{Config: c.policy.Defaults()}
	}
	if w.L4 != nil {
		s.l4, err = c.compileL4(w.L4)
		if err != nil {
			s.rejected = true
			log.Printf("node rejected listener plan: %v", err)
		}
		if s.l4 != nil && s.fallback.HTTPSAddr != "" {
			for i, l := range s.l4.Config.Listeners {
				if l.TLSFallback != nil {
					continue
				}
				for _, r := range l.TLS {
					if !r.Disabled && r.Action == "homeguard-https" {
						s.l4.Config.Listeners[i].TLSFallback = &l4.Target{Address: s.fallback.HTTPSAddr, Proxy: s.fallback.ProxyProtocol}
						break
					}
				}
			}
		}
	}
	return s, nil
}

func (c *Client) current() (*localState, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.state == nil || !time.Now().Before(c.until) {
		return nil, errLease
	}
	return c.state, nil
}

func (c *Client) SiteByDomain(_ context.Context, domain string) (store.Site, error) {
	s, err := c.current()
	if err != nil {
		return store.Site{}, err
	}
	site, ok := s.routes[strings.ToLower(strings.TrimSuffix(domain, "."))]
	if !ok {
		return store.Site{}, sql.ErrNoRows
	}
	return site, nil
}

// HTTPFallback rechecks the host against the same leased snapshot as the
// target. A newly assigned site must never go to an unrelated upstream.
func (c *Client) HTTPFallback(r *http.Request, domain string) string {
	s, err := c.current()
	if err != nil || domain == "" || cleanHost(domain) == c.controlHost || s.proxy.IsHTTPS(r) {
		return ""
	}
	if _, ok := s.routes[cleanHost(domain)]; ok {
		return ""
	}
	return s.fallback.HTTPURL
}

func (c *Client) HTTPSFallbackEnabled() bool {
	s, err := c.current()
	return err == nil && s.fallback.HTTPSAddr != ""
}

// HTTPSFallback classifies by site assignment, not certificate availability.
// A missing key (including a revoked wildcard grant) must fail closed.
func (c *Client) HTTPSFallback(sni string) (address, protocol string) {
	s, err := c.current()
	name := cleanHost(sni)
	if err != nil || name == "" || name == c.controlHost || net.ParseIP(name) != nil || !store.ValidHTTPAuthority(name) || strings.Contains(name, ":") {
		return "", ""
	}
	if _, ok := s.routes[name]; ok {
		return "", ""
	}
	return s.fallback.HTTPSAddr, s.fallback.ProxyProtocol
}

func (c *Client) IdentityKey(_ context.Context, site store.Site) (string, error) {
	s, err := c.current()
	if err != nil {
		return "", err
	}
	key, ok := s.keys[site.ID]
	if !ok {
		return "", sql.ErrNoRows
	}
	return key, nil
}

func (c *Client) Authorization() (json.RawMessage, error) {
	s, err := c.current()
	if err != nil {
		return nil, err
	}
	return s.auth, nil
}

func (c *Client) ClientIPHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		policy := clientip.Policy{Mode: "direct"}
		if s, err := c.current(); err == nil {
			policy = s.proxy
		}
		next.ServeHTTP(w, policy.Request(r))
	})
}

func (c *Client) Call(ctx context.Context, input []byte) ([]byte, error) {
	return c.sessionRPC(ctx, "Admit", input)
}

func (c *Client) sessionRPC(ctx context.Context, method string, input []byte) ([]byte, error) {
	c.mu.RLock()
	proof := c.session
	valid := c.state != nil && time.Now().Before(c.until)
	c.mu.RUnlock()
	if proof == "" || !valid {
		return nil, errLease
	}
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.token, "node-session", proof)
	var reply wrapperspb.BytesValue
	err := c.conn.Invoke(ctx, ServicePrefix+method, wrapperspb.Bytes(input), &reply)
	return reply.Value, err
}
