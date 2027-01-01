package nodelink

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"homelab-gateway/internal/clientip"
	"homelab-gateway/internal/store"
)

type directory interface {
	NodeByToken(context.Context, string) (store.GatewayNode, error)
	NodeSites(context.Context, int64) ([]store.Site, error)
	NodeFallback(context.Context, int64) (store.NodeFallback, error)
	TouchNode(context.Context, int64) error
	ReportNodeConfig(context.Context, int64, store.NodeReport, [32]byte) error
	DataPlaneIdentityHeaderKey(context.Context, store.Site) (string, error)
	ProxySettings() clientip.Policy
}

type session struct {
	http01, wantsTLS bool
	proof            string
	applied          uint64
	challenges       []httpChallenge // from the last acknowledged full snapshot
	seen             time.Time
	build            nodeBuild
	revoked          bool
	upgrade          *upgradeJob
	restart          *restartJob
}

type Server struct {
	writeL4        l4Writer
	certificates   certificateSource
	challenges     map[challengeKey]httpChallenge
	nodes          directory
	authorization  func(context.Context) (json.RawMessage, error)
	bridge         func(context.Context, int64, []byte) ([]byte, error)
	rpc            *grpc.Server
	mu             sync.Mutex
	active         map[int64]*session
	last           map[int64]time.Time
	generation     uint64
	wake, progress chan struct{}
	build          Build
	upgradeSource  *upgradeSource
	closeSource    func() error
	closeOnce      sync.Once
}

func NewServer(nodes directory, authorization func(context.Context) (json.RawMessage, error), bridge func(context.Context, int64, []byte) ([]byte, error)) *Server {
	s := &Server{nodes: nodes, authorization: authorization, bridge: bridge, active: map[int64]*session{}, last: map[int64]time.Time{}, wake: make(chan struct{}), progress: make(chan struct{}), rpc: grpc.NewServer(grpc.MaxRecvMsgSize(maxMessage), grpc.MaxSendMsgSize(maxMessage))}
	s.rpc.RegisterService(&serviceDescription, s)
	return s
}

func (s *Server) Handler() http.Handler { return s.rpc }
func (s *Server) Stop() {
	s.closeOnce.Do(func() {
		s.rpc.Stop()
		if s.closeSource != nil {
			_ = s.closeSource()
		}
	})
}

func (s *Server) LastSeen(id int64) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.last[id]
	p := s.active[id]
	return t, p != nil && !p.revoked && time.Since(p.seen) < lease
}

func (s *Server) notifyLocked() {
	s.generation++
	close(s.wake)
	s.wake = make(chan struct{})
}

func (s *Server) Notify() { s.mu.Lock(); defer s.mu.Unlock(); s.notifyLocked() }

// Wait only for streams connected at the time of this write. An offline node
// will take a full snapshot when it next authenticates.
func (s *Server) NotifyAndWait(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	s.mu.Lock()
	s.notifyLocked()
	want := s.generation
	targets := make(map[int64]*session, len(s.active))
	for id, p := range s.active {
		targets[id] = p
	}
	for {
		for id, p := range targets {
			if s.active[id] != p || p.applied >= want {
				delete(targets, id)
			}
		}
		if len(targets) == 0 {
			s.mu.Unlock()
			return nil
		}
		changed := s.progress
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
		s.mu.Lock()
	}
}

func (s *Server) signalProgress() { close(s.progress); s.progress = make(chan struct{}) }

func (s *Server) identify(ctx context.Context) (int64, error) {
	return s.identifyNode(ctx, metadata.ValueFromIncomingContext(ctx, "authorization"))
}

func (s *Server) identifyNode(ctx context.Context, headers []string) (int64, error) {
	if len(headers) != 1 || !strings.HasPrefix(headers[0], "Bearer ") {
		return 0, status.Error(codes.Unauthenticated, "node token required")
	}
	token := strings.TrimPrefix(headers[0], "Bearer ")
	if token == "" || len(token) > 4096 {
		return 0, status.Error(codes.Unauthenticated, "invalid node token")
	}
	node, err := s.nodes.NodeByToken(ctx, token)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, status.Error(codes.Unauthenticated, "invalid node token")
	}
	if err != nil {
		return 0, status.Error(codes.Unavailable, "node directory unavailable")
	}
	if node.ID <= 0 {
		return 0, status.Error(codes.Unauthenticated, "invalid node token")
	}
	return node.ID, nil
}

func (s *Server) load(ctx context.Context, id int64, auth json.RawMessage, p clientip.Policy) (*snapshot, error) {
	sites, err := s.nodes.NodeSites(ctx, id)
	if err != nil {
		return nil, err
	}
	state := &snapshot{Authorization: auth, ProxyMode: p.Mode, ProxyRanges: p.Ranges()}
	fallback, err := s.nodes.NodeFallback(ctx, id)
	if err != nil {
		return nil, err
	}
	if fallback != (store.NodeFallback{}) {
		state.Fallback = &fallback
	}
	for _, site := range sites {
		var key string
		if h := site.IdentityHeaders; h != nil && h.Enabled && h.HasKey {
			key, err = s.nodes.DataPlaneIdentityHeaderKey(ctx, site)
			if err != nil {
				return nil, err
			}
		}
		state.Routes = append(state.Routes, route{Site: site, Key: key, ShowName: site.ShowSiteNameOnError})
	}
	return state, nil
}

func (s *Server) connect(stream grpc.ServerStream) error {
	ctx := stream.Context()
	headers := metadata.ValueFromIncomingContext(ctx, "authorization")
	id, err := s.identifyNode(ctx, headers)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(strings.TrimPrefix(headers[0], "Bearer ")))
	p := &session{proof: rand.Text(), build: connectedBuild(ctx)}
	p.http01 = declares(ctx, "homeguard-http01")
	p.wantsTLS = declares(ctx, "homeguard-tls")
	p.build.report.L4 = incomingPolicy(ctx)
	s.mu.Lock()
	if s.active[id] != nil {
		s.mu.Unlock()
		return status.Error(codes.AlreadyExists, "node already connected")
	}
	s.active[id] = p
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.active, id); s.signalProgress(); s.mu.Unlock() }()
	acks := make(chan *wrapperspb.UInt64Value)
	readErr := make(chan error, 1)
	go func() {
		for {
			var ack wrapperspb.UInt64Value
			if err := stream.RecvMsg(&ack); err != nil {
				readErr <- err
				return
			}
			select {
			case acks <- &ack:
			case <-ctx.Done():
				return
			}
		}
	}()
	var previous json.RawMessage
	var previousProxy clientip.Policy
	var applied uint64
	var persisted time.Time
	for seq := uint64(1); ; seq++ {
		s.mu.Lock()
		gen, wake := s.generation, s.wake
		s.mu.Unlock()
		current, err := s.identify(ctx)
		if err == nil && current != id {
			err = status.Error(codes.Unauthenticated, "node identity changed")
		}
		if status.Code(err) == codes.Unauthenticated {
			s.mu.Lock()
			p.revoked = true
			s.mu.Unlock()
			// A connected node clears its authority before acknowledging a
			// revocation. NotifyAndWait cannot race a last cached admission.
			if sendErr := sendUpdate(stream, update{Seq: seq, Revoked: true, Deadline: time.Now().Add(lease)}, acks, readErr); sendErr != nil {
				return sendErr
			}
			return err
		}
		if err != nil {
			return err
		}
		auth, err := s.authorization(ctx)
		if err != nil {
			return status.Error(codes.Unavailable, "authorization state unavailable")
		}
		proxy := s.nodes.ProxySettings()
		frame := update{Seq: seq, Deadline: time.Now().Add(lease)}
		s.mu.Lock()
		if job := p.upgrade; job != nil && job.state == "queued" && time.Now().Before(job.until) {
			frame.Upgrade = &job.offer
		}
		if job := p.restart; job != nil && job.ready && !job.sent && time.Now().Before(job.until) {
			frame.Restart = job.id
		}
		s.mu.Unlock()
		if seq == 1 {
			frame.Session = p.proof
		}
		if seq == 1 || gen != applied || !bytes.Equal(auth, previous) || proxy.Mode != previousProxy.Mode || proxy.Ranges() != previousProxy.Ranges() {
			frame.State, err = s.load(ctx, id, auth, proxy)
			if err == nil {
				err = s.loadL4(ctx, id, p, frame.State)
			}
			if err == nil && s.certificates != nil {
				err = s.loadCertificates(ctx, id, p, frame.State)
			}
			if err != nil {
				if frame.State != nil {
					clearPEM(frame.State)
				}
				return status.Error(codes.Unavailable, "node snapshot unavailable")
			}
			// Credentials or assignments may have changed while loading keys.
			// Discard stale material before exposing it to the transport.
			if len(frame.State.Certificates) != 0 || frame.State.L4 != nil && len(frame.State.L4.Materials) > 0 {
				current, err = s.identify(ctx)
				if err != nil || current != id {
					clearPEM(frame.State)
					if err != nil {
						return err
					}
					return status.Error(codes.Unauthenticated, "node identity changed")
				}
				select {
				case <-wake:
					clearPEM(frame.State)
					seq-- // retry the same unsent frame
					continue
				default:
				}
			}
			previous = auth
			previousProxy = proxy
		}
		if err = sendUpdate(stream, frame, acks, readErr); err != nil {
			return err
		}
		if seq == 1 {
			// Only the authenticated winner of the connection slot may publish,
			// after it has accepted the complete initial snapshot. Rotation
			// invalidates a pending write as well as the previous report.
			err = s.nodes.ReportNodeConfig(ctx, id, p.build.report, digest)
			if errors.Is(err, sql.ErrNoRows) {
				return status.Error(codes.Unauthenticated, "node identity changed")
			}
			if err != nil {
				return status.Error(codes.Unavailable, "cannot record node capabilities")
			}
		}
		if frame.State != nil && frame.State.L4 != nil {
			if dir, ok := s.nodes.(l4Directory); ok {
				plan := frame.State.L4
				if err = dir.AckL4(ctx, id, plan.Revision, plan.Issue, digest); err != nil {
					return status.Error(codes.Unavailable, "listener status unavailable")
				}
			}
		}
		now := time.Now()
		if now.Sub(persisted) >= heartbeat {
			if err = s.nodes.TouchNode(ctx, id); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return status.Error(codes.Unavailable, "cannot update node status")
			}
			persisted = now
		}
		s.mu.Lock()
		if job := p.restart; job != nil && job.id == frame.Restart {
			job.sent = true
		}
		p.applied = gen
		if frame.State != nil {
			p.challenges = frame.State.Challenges
		}
		p.seen = now
		s.last[id] = now
		s.signalProgress()
		s.mu.Unlock()
		applied = gen
		select {
		case <-wake:
		case <-time.After(heartbeat):
		case err := <-readErr:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func sendUpdate(stream grpc.ServerStream, frame update, acks <-chan *wrapperspb.UInt64Value, readErr <-chan error) error {
	raw, err := json.Marshal(frame)
	if frame.State != nil {
		clearPEM(frame.State)
	}
	if err != nil {
		return status.Error(codes.Internal, "cannot encode node snapshot")
	}
	timer := time.NewTimer(time.Until(frame.Deadline))
	defer timer.Stop()
	timedOut := status.Error(codes.DeadlineExceeded, "node acknowledgement expired")
	// SendMsg can block on HTTP/2 flow control if a peer stops reading. End
	// the handler and release the slot when the lease ends in that case too.
	sent := make(chan error, 1)
	go func() { sent <- stream.SendMsg(wrapperspb.Bytes(raw)) }()
	select {
	case err = <-sent:
		if err != nil {
			return err
		}
	case <-timer.C:
		return timedOut
	case err = <-readErr:
		return err
	case <-stream.Context().Done():
		return stream.Context().Err()
	}
	select {
	case ack := <-acks:
		if frame.State != nil && frame.State.L4 != nil && ack.Value == frame.Seq|rejectedL4 {
			frame.State.L4.Issue = "配置未完全生效，其他可用监听可能已更新。请检查本地授权、端口冲突和节点日志"
			return nil
		}
		if ack.Value != frame.Seq {
			return status.Error(codes.FailedPrecondition, "unexpected configuration acknowledgement")
		}
		return nil
	case <-timer.C:
		return timedOut
	case err = <-readErr:
		return err
	case <-stream.Context().Done():
		return stream.Context().Err()
	}
}

func (s *Server) sessionNode(ctx context.Context) (int64, error) {
	id, err := s.identify(ctx)
	if err != nil {
		return 0, err
	}
	proof := metadata.ValueFromIncomingContext(ctx, "node-session")
	s.mu.Lock()
	p := s.active[id]
	ok := p != nil && !p.revoked && len(proof) == 1 && subtle.ConstantTimeCompare([]byte(proof[0]), []byte(p.proof)) == 1
	s.mu.Unlock()
	if !ok {
		return 0, status.Error(codes.PermissionDenied, "active node connection required")
	}
	return id, nil
}

func (s *Server) admit(ctx context.Context, req *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error) {
	id, err := s.sessionNode(ctx)
	if err != nil {
		return nil, err
	}
	response, err := s.bridge(ctx, id, req.Value)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "admission service unavailable")
	}
	return wrapperspb.Bytes(response), nil
}
