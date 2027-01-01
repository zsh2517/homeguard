package nodelink

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/metadata"
	"homelab-gateway/internal/l4"
	"homelab-gateway/internal/store"
)

// A peer only uses the high ACK bit when a v1 L4 plan was present. An old
// peer continues to receive precisely the previous snapshot and sequence.
const rejectedL4 uint64 = 1 << 63
const policyHeader = "homeguard-l4-v1-bin"

type l4Directory interface {
	NodeL4(context.Context, int64, l4.Policy) (*store.L4Snapshot, error)
	AckL4(context.Context, int64, int64, string, [32]byte) error
}

func incomingPolicy(ctx context.Context) *l4.Policy {
	values := metadata.ValueFromIncomingContext(ctx, policyHeader)
	var p l4.Policy
	if len(values) != 1 || len(values[0]) > 8192 || json.Unmarshal([]byte(values[0]), &p) != nil {
		return nil
	}
	if _, err := p.Ports(); err != nil {
		return nil
	}
	p.Secure = p.Secure && declares(ctx, "homeguard-tls")
	return &p
}

func (c *Client) ConfigureL4(p l4.Policy, apply func(*l4.Plan) error) {
	p.Secure = c.upgradeTransport
	c.policy = &p
	c.applyL4 = apply
}

func (c *Client) l4Metadata(ctx context.Context) context.Context {
	if c.policy == nil {
		return ctx
	}
	data, _ := json.Marshal(c.policy)
	return metadata.AppendToOutgoingContext(ctx, policyHeader, string(data))
}

func (c *Client) compileL4(w *store.L4Snapshot) (*l4.Plan, error) {
	if c.policy == nil {
		return nil, errors.New("节点未启用四层配置")
	}
	features, err := l4.FeatureMap(w.Features)
	if err != nil {
		return nil, err
	}
	refs, err := c.policy.Validate(w.Config, features)
	if err != nil {
		return nil, err
	}
	plan := &l4.Plan{Config: w.Config, Features: features, Certificates: map[string]tls.Certificate{}, Trust: map[string]*x509.CertPool{}}
	for key, m := range w.Materials {
		purpose, id, _ := strings.Cut(key, ":")
		if !refs.Certificates[l4.Reference{ID: m.ID, Purpose: purpose}] || id != strconv.FormatInt(m.ID, 10) {
			return nil, errors.New("未获授权的证书材料")
		}
		if purpose == "trust" {
			pool := x509.NewCertPool()
			if len(m.Key) > 0 || !pool.AppendCertsFromPEM(m.Chain) {
				return nil, errors.New("无效的信任证书")
			}
			plan.Trust[id] = pool
			continue
		}
		var pair tls.Certificate
		secretDo(func() { pair, err = tls.X509KeyPair(m.Chain, m.Key) })
		if err != nil || pair.Leaf == nil || pair.Leaf.IsCA {
			return nil, errors.New("无效的四层身份证书")
		}
		plan.Certificates[id] = pair
	}
	// Keep a rule whose material was withdrawn in its original position.
	// The engine will close a matching connection without trying a fallback.
	for ref, active := range refs.Certificates {
		key := ref.Purpose + ":" + strconv.FormatInt(ref.ID, 10)
		if _, ok := w.Materials[key]; active && !ok && w.Issue == "" {
			return plan, fmt.Errorf("缺少四层证书 #%d", ref.ID)
		}
	}
	return plan, nil
}

func (c *Client) clearStateLocked() {
	c.state = nil
	if c.applyL4 != nil {
		_ = c.applyL4(nil)
	}
}

// Re-check the lease before dispatch. Existing TCP tunnels have their own
// connection lifetime, but an expired session admits no new connections.
func (c *Client) L4Ready(plan *l4.Plan) bool {
	s, err := c.current()
	return err == nil && s.l4 == plan
}
func (c *Client) OwnsSNI(sni string) bool {
	s, err := c.current()
	if err != nil {
		return true
	}
	_, ok := s.routes[cleanHost(sni)]
	return ok
}
func (c *Client) ReservedSNI(sni string) bool {
	if sni == "" {
		return false
	}
	if cleanHost(sni) == c.controlHost {
		return true
	}
	s, err := c.current()
	return err != nil || s.routes[cleanHost(sni)].IsControl
}

type decryptedKey struct{}

// HTTP/2 prior knowledge and HTTP/1.1 both use the original handshake
// context on every request after a TLS branch has consumed the records.
func WebConnContext(ctx context.Context, conn net.Conn) context.Context {
	if d, ok := conn.(*l4.Decrypted); ok {
		return context.WithValue(ctx, decryptedKey{}, d)
	}
	return ctx
}

func RestoreTLS(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d, ok := r.Context().Value(decryptedKey{}).(*l4.Decrypted); ok {
			if (d.State.NegotiatedProtocol == "h2") != (r.ProtoMajor == 2) {
				http.Error(w, "incompatible protocol", http.StatusBadRequest)
				return
			}
			r.TLS = &d.State
		}
		h.ServeHTTP(w, r)
	})
}

func (s *localState) authorizedCertificate(r *http.Request, name string) bool {
	cert := s.certs[name]
	if d, ok := r.Context().Value(decryptedKey{}).(*l4.Decrypted); ok {
		if s.l4 == nil || name == "" {
			return false
		}
		entry, ok := s.l4.Certificates[d.Certificate]
		if !ok || entry.Leaf == nil || entry.Leaf.VerifyHostname(name) != nil {
			return false
		}
		cert = &entry
	}
	now := time.Now()
	return cert != nil && cert.Leaf != nil && !now.Before(cert.Leaf.NotBefore) && now.Before(cert.Leaf.NotAfter)
}

func (s *Server) loadL4(ctx context.Context, id int64, p *session, state *snapshot) error {
	directory, ok := s.nodes.(l4Directory)
	if !ok || p.build.report.L4 == nil {
		return nil
	}
	plan, err := directory.NodeL4(ctx, id, *p.build.report.L4)
	if err != nil {
		return fmt.Errorf("l4 snapshot: %w", err)
	}
	state.L4 = plan
	return nil
}
