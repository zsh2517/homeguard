package nodelink

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"homelab-gateway/internal/store"
)

const (
	maxUpgradeSize = 128 << 20
	upgradeChunk   = 256 << 10
	upgradeWindow  = 10 * time.Minute
)

type Build struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

type Upgrade struct {
	Build
	ID     string `json:"id"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type UpgradeStatus struct {
	Version       string
	TargetVersion string
	Allowed       bool
	Issue         string
	State         string
	CanRestart    bool
	Restarting    bool
}

type nodeBuild struct {
	Build
	allowed, canRestart bool
	report              store.NodeReport
}

type upgradeJob struct {
	offer Upgrade
	state string
	until time.Time
}

type restartJob struct {
	id          string
	until       time.Time
	ready, sent bool
}

type upgradeSource struct {
	offer Upgrade
	file  io.ReaderAt
}

func releaseVersion(s string) ([3]uint64, bool) {
	var version [3]uint64
	if len(s) > 32 {
		return version, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != len(version) {
		return version, false
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return version, false
		}
		version[i] = n
	}
	return version, true
}

func newerRelease(next, current string) bool {
	target, ok := releaseVersion(next)
	have, haveVersion := releaseVersion(current)
	return ok && haveVersion && slices.Compare(target[:], have[:]) > 0
}

func validPlatform(value string) bool {
	return len(value) > 0 && len(value) <= 32 && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) < 0
}

func connectedBuild(ctx context.Context) nodeBuild {
	read := func(key string) string {
		values := metadata.ValueFromIncomingContext(ctx, key)
		if len(values) == 1 {
			return values[0]
		}
		return ""
	}
	build := Build{Version: read("homeguard-version"), OS: read("homeguard-goos"), Arch: read("homeguard-goarch")}
	if _, ok := releaseVersion(build.Version); !ok {
		// The initial release used this wire protocol without build metadata.
		return nodeBuild{Build: Build{Version: "0.1.0"}, report: store.NodeReport{Version: "0.1.0", Legacy: true, UpgradeIssue: "legacy_disabled"}}
	}
	if !validPlatform(build.OS) || !validPlatform(build.Arch) {
		build.OS, build.Arch = "", ""
	}
	allowed := read("homeguard-allow-upgrade") == "true" && build.OS != ""
	r := store.NodeReport{Version: build.Version, OS: build.OS, Arch: build.Arch,
		CanRestart: read("homeguard-allow-restart") == "true"}
	// Older nodes send only the effective flag. Their TOML and any reason
	// for disabling upgrades cannot be inferred from that flag.
	if len(metadata.ValueFromIncomingContext(ctx, "homeguard-upgrade-configured")) == 0 {
		r.Legacy, r.AllowUpgrade = true, allowed
		if !allowed {
			r.UpgradeIssue = "legacy_disabled"
		}
	} else {
		r.AllowUpgrade = read("homeguard-upgrade-configured") == "true"
		r.UpgradeIssue = read("homeguard-upgrade-issue")
		switch {
		case !r.AllowUpgrade:
			r.UpgradeIssue = "local_disabled"
		case !r.Valid() || (!allowed && r.UpgradeIssue == ""):
			r.UpgradeIssue = "installer"
		}
		if r.OS == "" {
			r.Legacy, r.AllowUpgrade, r.UpgradeIssue = true, false, "legacy_disabled"
		}
	}
	return nodeBuild{Build: build, report: r, allowed: allowed && r.AllowUpgrade && r.UpgradeIssue == "", canRestart: r.CanRestart}
}

// ConfigureUpgrade records the live controller build. executable must denote
// the same running executable and remain open until the server stops.
func (s *Server) ConfigureUpgrade(build Build, executable io.ReaderAt, size int64) error {
	s.build = build
	if executable == nil {
		return nil
	}
	if _, ok := releaseVersion(build.Version); !ok || !validPlatform(build.OS) || !validPlatform(build.Arch) || size <= 0 || size > maxUpgradeSize {
		return errors.New("invalid HomeGuard executable version, platform or size")
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.NewSectionReader(executable, 0, size)); err != nil || n != size {
		return errors.New("could not checksum the running HomeGuard executable")
	}
	s.upgradeSource = &upgradeSource{offer: Upgrade{Build: build, Size: size, SHA256: hex.EncodeToString(h.Sum(nil))}, file: executable}
	return nil
}

// SetUpgradeSourceClose registers the cleanup of the pinned executable before
// starting the listener.
func (s *Server) SetUpgradeSourceClose(close func() error) { s.closeSource = close }

func (s *Server) UpgradeStatus(id int64) UpgradeStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.upgradeStatusLocked(id)
}

func (s *Server) upgradeStatusLocked(id int64) UpgradeStatus {
	p := s.active[id]
	online := p != nil && !p.revoked && time.Since(p.seen) < lease
	if !online {
		return UpgradeStatus{State: "offline", TargetVersion: s.build.Version}
	}
	build := p.build
	view := UpgradeStatus{Version: build.Version, TargetVersion: s.build.Version, Allowed: build.allowed, Issue: build.report.UpgradeIssue}
	now := time.Now()
	view.Restarting = p.restart != nil && now.Before(p.restart.until)
	busy := p.upgrade != nil && p.upgrade.state != "failed" && now.Before(p.upgrade.until)
	view.CanRestart = build.canRestart && !busy && !view.Restarting
	switch {
	case !build.allowed:
		view.State = "disabled"
	case view.Restarting:
		view.State = "restarting"
	case !newerRelease(s.build.Version, build.Version):
		view.State = "current"
	case s.upgradeSource == nil:
		view.State = "unavailable"
	case build.OS != s.build.OS || build.Arch != s.build.Arch:
		view.State = "platform"
	case p.upgrade == nil:
		view.State = "available"
	case p.upgrade.state == "failed" || !time.Now().Before(p.upgrade.until):
		view.State = "failed"
	case p.upgrade.state == "authorizing":
		view.State = "queued"
	case p.upgrade.state == "downloaded":
		view.State = "downloading"
	default:
		view.State = p.upgrade.state
	}
	return view
}

// RequestUpgrade queues at most one job for this live session. The optional
// authorization hook can durably audit the action before publishing the offer.
func (s *Server) RequestUpgrade(id int64, authorize ...func() error) error {
	s.mu.Lock()
	view := s.upgradeStatusLocked(id)
	p := s.active[id]
	if view.State != "available" && view.State != "failed" {
		s.mu.Unlock()
		switch view.State {
		case "offline":
			return errors.New("节点当前离线。")
		case "disabled":
			return errors.New("节点未允许远程更新。")
		case "current":
			return errors.New("无更新内容。")
		case "platform":
			return errors.New("节点与控制面的运行平台不同。")
		case "unavailable":
			return errors.New("当前控制面没有可分发的程序。")
		default:
			return errors.New("节点已有更新任务。")
		}
	}
	job := &upgradeJob{offer: s.upgradeSource.offer, state: "authorizing", until: time.Now().Add(upgradeWindow)}
	job.offer.ID = rand.Text()
	p.upgrade = job
	s.mu.Unlock()

	var err error
	if len(authorize) != 0 && authorize[0] != nil {
		err = authorize[0]()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if p.upgrade == job {
			p.upgrade = nil
		}
		return err
	}
	if s.active[id] != p || p.revoked || p.upgrade != job || time.Since(p.seen) >= lease {
		if p.upgrade == job {
			p.upgrade = nil
		}
		return errors.New("节点连接已经改变，请刷新状态。")
	}
	job.state = "queued"
	s.notifyLocked()
	return nil
}

// RequestRestart sends one restart command to a connected node and expires
// the command on disconnect. This is independent of executable updates.
func (s *Server) RequestRestart(id int64, authorize ...func() error) error {
	s.mu.Lock()
	view := s.upgradeStatusLocked(id)
	p := s.active[id]
	if !view.CanRestart {
		s.mu.Unlock()
		if view.State == "offline" {
			return errors.New("节点当前离线。")
		}
		if !p.build.canRestart {
			return errors.New("该节点未允许单独远程重启。")
		}
		return errors.New("节点正在重启或更新。")
	}
	job := &restartJob{id: rand.Text(), until: time.Now().Add(30 * time.Second)}
	p.restart = job
	s.mu.Unlock()

	var err error
	if len(authorize) != 0 && authorize[0] != nil {
		err = authorize[0]()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if p.restart == job {
			p.restart = nil
		}
		return err
	}
	if s.active[id] != p || p.revoked || p.restart != job || time.Since(p.seen) >= lease {
		if p.restart == job {
			p.restart = nil
		}
		return errors.New("节点连接已经改变，请刷新状态。")
	}
	job.ready = true
	s.notifyLocked()
	return nil
}

// upgradeJobLocked checks that the authenticated connection remains live, with
// the exact server-issued proof and job ID. The caller holds the server lock.
func (s *Server) upgradeJobLocked(ctx context.Context, id int64, jobID string) (*upgradeJob, error) {
	proof := metadata.ValueFromIncomingContext(ctx, "node-session")
	p := s.active[id]
	if p == nil || p.revoked || !p.build.allowed || time.Since(p.seen) >= lease || len(proof) != 1 ||
		subtle.ConstantTimeCompare([]byte(proof[0]), []byte(p.proof)) != 1 {
		return nil, status.Error(codes.PermissionDenied, "active upgrade-enabled node connection required")
	}
	if p.upgrade == nil || p.upgrade.offer.ID != jobID || !time.Now().Before(p.upgrade.until) {
		return nil, status.Error(codes.PermissionDenied, "active upgrade offer required")
	}
	return p.upgrade, nil
}

func (s *Server) downloadUpgrade(stream grpc.ServerStream) error {
	ctx := stream.Context()
	id, err := s.identify(ctx)
	if err != nil {
		return err
	}
	req := new(wrapperspb.StringValue)
	if err := stream.RecvMsg(req); err != nil {
		return err
	}
	s.mu.Lock()
	job, err := s.upgradeJobLocked(ctx, id, req.Value)
	if err == nil {
		if job.state != "queued" {
			err = status.Error(codes.FailedPrecondition, "upgrade already started")
		} else {
			job.state = "downloading"
		}
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}

	finalState := "failed"
	defer func() {
		s.mu.Lock()
		if job.state == "downloading" {
			job.state = finalState
		}
		s.mu.Unlock()
	}()
	file := io.NewSectionReader(s.upgradeSource.file, 0, job.offer.Size)
	chunk := make([]byte, upgradeChunk)
	for remaining := job.offer.Size; remaining > 0; {
		s.mu.Lock()
		_, err := s.upgradeJobLocked(ctx, id, req.Value)
		s.mu.Unlock()
		if err != nil {
			return err
		}
		n, err := io.ReadFull(file, chunk[:min(int64(len(chunk)), remaining)])
		if err != nil {
			return status.Error(codes.Internal, "could not read the running executable")
		}
		if err := stream.SendMsg(wrapperspb.Bytes(chunk[:n])); err != nil {
			return err
		}
		remaining -= int64(n)
	}
	if current, err := s.identify(ctx); err != nil || current != id {
		return status.Error(codes.PermissionDenied, "node authorization changed during download")
	}
	s.mu.Lock()
	_, err = s.upgradeJobLocked(ctx, id, req.Value)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	finalState = "downloaded"
	return nil
}

type upgradeResult struct {
	ID        string `json:"id"`
	Installed bool   `json:"installed"`
}

func (s *Server) reportUpgrade(ctx context.Context, req *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error) {
	id, err := s.identify(ctx)
	if err != nil {
		return nil, err
	}
	var result upgradeResult
	if len(req.Value) > 256 || json.Unmarshal(req.Value, &result) != nil || result.ID == "" {
		return nil, status.Error(codes.InvalidArgument, "invalid upgrade result")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	job, err := s.upgradeJobLocked(ctx, id, result.ID)
	if err != nil {
		return nil, err
	}
	switch {
	case job.state == "downloaded" && result.Installed:
		job.state = "restarting"
	case !result.Installed && (job.state == "queued" || job.state == "downloading" || job.state == "downloaded"):
		job.state = "failed"
	case job.state == "failed" && !result.Installed:
	default:
		return nil, status.Error(codes.FailedPrecondition, "unexpected upgrade result")
	}
	return wrapperspb.Bytes(nil), nil
}

// LocalPermissions is set only during process startup. There are no fields
// for overriding it in controller-supplied configuration snapshots.
type LocalPermissions struct {
	AllowUpgrade, AllowRestart bool
	UpgradeIssue               string
}

func (c *Client) ConfigureUpgrade(build Build, local LocalPermissions, install func(context.Context, Upgrade, io.Reader) error, restart func()) {
	c.build, c.install, c.restart = build, install, restart
	switch {
	case !local.AllowUpgrade:
		local.UpgradeIssue = "local_disabled"
	case !c.upgradeTransport:
		local.UpgradeIssue = "transport"
	case install == nil && local.UpgradeIssue == "":
		local.UpgradeIssue = "installer"
	}
	c.permissions = local
}

func (c *Client) allowsUpgrade() bool {
	return c.permissions.AllowUpgrade && c.permissions.UpgradeIssue == "" && c.install != nil && c.upgradeTransport
}

func (c *Client) allowsRestart() bool {
	return c.permissions.AllowRestart && c.restart != nil
}

func (c *Client) upgradeMetadata(ctx context.Context) context.Context {
	if c.build.Version == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "homeguard-version", c.build.Version,
		"homeguard-goos", c.build.OS, "homeguard-goarch", c.build.Arch,
		"homeguard-allow-upgrade", strconv.FormatBool(c.allowsUpgrade()),
		"homeguard-upgrade-configured", strconv.FormatBool(c.permissions.AllowUpgrade),
		"homeguard-upgrade-issue", c.permissions.UpgradeIssue,
		"homeguard-allow-restart", strconv.FormatBool(c.allowsRestart()))
}

func (c *Client) acceptUpgrade(offer Upgrade) bool {
	if !c.allowsUpgrade() || len(offer.ID) == 0 || len(offer.ID) > 64 || offer.Size <= 0 || offer.Size > maxUpgradeSize ||
		len(offer.SHA256) != sha256.Size*2 || offer.OS != c.build.OS || offer.Arch != c.build.Arch || !newerRelease(offer.Version, c.build.Version) {
		return false
	}
	_, err := hex.DecodeString(offer.SHA256)
	return err == nil
}

func (c *Client) applyUpgrade(connection context.Context, proof string, offer Upgrade) {
	connection = metadata.AppendToOutgoingContext(connection, "node-session", proof)
	err := func() error {
		if !c.upgradeMu.TryLock() {
			return errors.New("another upgrade is still in progress")
		}
		defer c.upgradeMu.Unlock()
		ctx, cancel := context.WithTimeout(connection, upgradeWindow)
		defer cancel()
		stream, err := c.conn.NewStream(ctx, &serviceDescription.Streams[1], ServicePrefix+"DownloadUpgrade", grpc.MaxCallRecvMsgSize(upgradeChunk+1024))
		if err != nil {
			return err
		}
		if err := stream.SendMsg(wrapperspb.String(offer.ID)); err != nil {
			return err
		}
		if err := stream.CloseSend(); err != nil {
			return err
		}
		return c.install(ctx, offer, &upgradeReader{stream: stream})
	}()
	if err != nil {
		log.Printf("HomeGuard upgrade to %s failed: %v", offer.Version, err)
	}
	ctx, cancel := context.WithTimeout(connection, 5*time.Second)
	defer cancel()
	req, _ := json.Marshal(upgradeResult{ID: offer.ID, Installed: err == nil})
	if reportErr := c.conn.Invoke(ctx, ServicePrefix+"ReportUpgrade", wrapperspb.Bytes(req), new(wrapperspb.BytesValue)); reportErr != nil {
		log.Printf("could not report HomeGuard upgrade result: %v", reportErr)
	}
	if err == nil && c.restart != nil {
		log.Printf("HomeGuard %s installed; restarting", offer.Version)
		c.restart()
	}
}

type upgradeReader struct {
	stream grpc.ClientStream
	chunk  []byte
}

func (r *upgradeReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if len(r.chunk) == 0 {
		part := new(wrapperspb.BytesValue)
		if err := r.stream.RecvMsg(part); err != nil {
			return 0, err
		}
		if len(part.Value) == 0 || len(part.Value) > upgradeChunk {
			return 0, fmt.Errorf("unexpected executable chunk size %d", len(part.Value))
		}
		r.chunk = part.Value
	}
	n := copy(dst, r.chunk)
	r.chunk = r.chunk[n:]
	return n, nil
}
