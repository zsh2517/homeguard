package identity

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/visitor"
)

const maxLoginForm = 16 << 10
const maxNodeRequest = 256 << 10
const maxLogHost = 512

// These messages carry only the fields used by the site login UI, the
// credential check and the optional access log. They cannot relay an upstream request.
type nodeRequest struct {
	Action      string
	SiteID      int64
	Host        string
	Session     string            `json:",omitempty"`
	Method      string            `json:",omitempty"`
	URI         string            `json:",omitempty"`
	IP          string            `json:",omitempty"`
	Cookies     map[string]string `json:",omitempty"`
	ContentType string            `json:",omitempty"`
	Origin      string            `json:",omitempty"`
	FetchSite   string            `json:",omitempty"`
	Form        []byte            `json:",omitempty"`
	Access      *nodeAccess       `json:",omitempty"`
	Requests    []accesslog.Entry `json:",omitempty"`
}

type nodeAccess struct {
	Result, Method, Username, Reason string
	Detailed                         bool
}

type nodeReply struct {
	Status    int
	Header    http.Header          `json:",omitempty"`
	Body      []byte               `json:",omitempty"`
	State     string               `json:",omitempty"`
	Principal *store.SitePrincipal `json:",omitempty"`
	// SitePrincipal omits secret material from JSON by design. This explicit
	// field is set only on a site-scoped RPC when that upstream requests the password.
	PasswordValue string          `json:",omitempty"`
	Revision      json.RawMessage `json:",omitempty"`
	ValidFor      time.Duration   `json:",omitempty"`
}

func (s *Service) NodeAuthorization(ctx context.Context) (json.RawMessage, error) {
	var version int64
	err := s.db.DB.QueryRowContext(ctx, "SELECT version FROM node_auth_revision WHERE singleton").Scan(&version)
	return json.RawMessage(strconv.FormatInt(version, 10)), err
}

func isLoginPath(path string) bool {
	return path == loginPath || path == accountPath || path == CallbackPath
}

// Login and OIDC URLs can include sensitive handshake parameters. Only
// ordinary site requests, including denied requests, enter the request log.
func IsGatewayEndpoint(path string) bool {
	return isLoginPath(path) || path == visitor.ScriptPath
}

func nodeHTTPResponse(w *httptest.ResponseRecorder) nodeReply {
	return nodeReply{Status: w.Code, Header: w.Header(), Body: w.Body.Bytes()}
}

// NodeCall runs behind the node-authenticated gRPC service. The transport supplies
// nodeID. Every operation resolves the host again against that node's live assignments.
func (s *Service) NodeCall(ctx context.Context, nodeID int64, input []byte) ([]byte, error) {
	var msg nodeRequest
	if len(input) > maxNodeRequest || json.Unmarshal(input, &msg) != nil || msg.SiteID <= 0 {
		return nil, errors.New("invalid gateway request")
	}
	authority, err := url.Parse("http://" + msg.Host)
	if err != nil || authority.Host == "" || authority.Host != msg.Host || authority.Hostname() == "" {
		return nil, errors.New("invalid site host")
	}
	if msg.Action == "request_log" {
		if len(msg.Host) > maxLogHost {
			return nil, errors.New("invalid log host")
		}
		if err := s.db.AppendRequestLogs(ctx, nodeID, msg.SiteID, authority.Hostname(), msg.Host, msg.Requests); err != nil {
			return nil, err
		}
		return json.Marshal(nodeReply{Status: http.StatusNoContent})
	}
	var revision json.RawMessage
	if msg.Action == "credential" {
		// Read before resolving either the assignment or its credential. An
		// in-flight lookup must never be cached under a newer policy revision.
		revision, err = s.NodeAuthorization(ctx)
		if err != nil {
			return nil, err
		}
	}
	site, err := s.db.NodeSiteByDomain(ctx, nodeID, authority.Hostname())
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (site.ID != msg.SiteID || !site.Enabled)) {
		w := httptest.NewRecorder()
		visitor.Error(w, store.Site{}, http.StatusNotFound, "站点不存在", "这个域名没有对应的已启用站点，请确认访问地址。")
		return json.Marshal(nodeHTTPResponse(w))
	}
	if err != nil {
		return nil, err
	}
	var reply nodeReply
	switch msg.Action {
	case "credential":
		reply, err = s.checkNodeCredential(ctx, site, msg.Session, revision)
	case "login", "access":
		var r *http.Request
		r, err = msg.httpRequest(ctx)
		if err != nil {
			return nil, err
		}
		if msg.Action == "access" {
			if msg.Access == nil || (msg.Access.Result != "success" && msg.Access.Result != "failure") {
				return nil, errors.New("invalid gateway audit event")
			}
			// Reapply the current site's audit policy even to a stale sender.
			a := msg.Access
			if site.AccessLogMode == "detailed" && !a.Detailed {
				site.AccessLogMode = "brief"
			}
			s.recordAccess(r, site, audit.Event{Result: a.Result, Method: a.Method, Username: a.Username, Reason: a.Reason})
			reply.Status = http.StatusNoContent
		} else {
			if !isLoginPath(r.URL.Path) {
				return nil, errors.New("unknown site login endpoint")
			}
			w := httptest.NewRecorder()
			s.Admit(w, r, site)
			reply = nodeHTTPResponse(w)
		}
	default:
		return nil, errors.New("unknown gateway operation")
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(reply)
}

func (m nodeRequest) httpRequest(ctx context.Context) (*http.Request, error) {
	u, err := url.ParseRequestURI(m.URI)
	if err != nil || u.IsAbs() || !strings.HasPrefix(m.URI, "/") || len(m.Form) > maxLoginForm {
		return nil, errors.New("invalid gateway request URI or form")
	}
	r, err := http.NewRequestWithContext(ctx, m.Method, u.RequestURI(), bytes.NewReader(m.Form))
	if err != nil {
		return nil, err
	}
	r.Host = m.Host
	r.RequestURI = u.RequestURI()
	if ip, err := netip.ParseAddr(m.IP); err == nil {
		r.RemoteAddr = netip.AddrPortFrom(ip, 0).String()
	}
	r.Header.Set("Content-Type", m.ContentType)
	r.Header.Set("Origin", m.Origin)
	r.Header.Set("Sec-Fetch-Site", m.FetchSite)
	for name, value := range m.Cookies {
		if name == siteCSRF || name == sessionCookie || (r.URL.Path == CallbackPath && name == "hg_flow_"+r.URL.Query().Get("state")) {
			r.AddCookie(&http.Cookie{Name: name, Value: value})
		}
	}
	return r, nil
}

func (s *Service) checkNodeCredential(ctx context.Context, site store.Site, raw string, revision json.RawMessage) (nodeReply, error) {
	if len(raw) != 43 {
		return nodeReply{}, errors.New("invalid gateway credential length")
	}
	allowed, p, expires, err := s.db.SiteSessionValidity(ctx, site.ID, digest(raw), site.IdentityHeaders)
	reply := nodeReply{Status: http.StatusOK, Principal: &p, Revision: revision}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		reply.State = "missing"
	case errors.Is(err, store.ErrSitePasswordDisabled):
		reply.State = "disabled"
	case errors.Is(err, store.ErrSitePasswordExpired):
		reply.State = "expired"
	case err != nil:
		return nodeReply{}, err
	case allowed:
		reply.State = "allow"
		reply.PasswordValue = p.PasswordValue
		reply.ValidFor = time.Until(expires)
	default:
		reply.State = "deny"
	}
	return reply, nil
}
