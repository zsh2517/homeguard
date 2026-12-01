package identity

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"sync"
	"time"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/clientip"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/visitor"
)

type nodeConnection interface {
	Call(context.Context, []byte) ([]byte, error)
	Authorization() (json.RawMessage, error)
}

type cachedIdentity struct {
	principal store.SitePrincipal
	until     time.Time
}

type nodeSessionKey struct {
	siteID int64
	hash   string
}

type NodeAdmission struct {
	link     nodeConnection
	mu       sync.Mutex
	revision string
	sessions map[nodeSessionKey]cachedIdentity
}

func NewNodeAdmission(link nodeConnection) *NodeAdmission {
	return &NodeAdmission{link: link}
}

func (a *NodeAdmission) Admit(w http.ResponseWriter, r *http.Request, site store.Site) *store.SitePrincipal {
	if !site.Enabled {
		http.NotFound(w, r)
		return nil
	}
	revision, err := a.link.Authorization()
	if err != nil || len(revision) == 0 {
		visitor.Error(w, site, http.StatusServiceUnavailable, "站点服务暂时不可用", "网关节点尚未同步有效的访问策略。")
		return nil
	}
	switch {
	case r.URL.Path == visitor.ScriptPath:
		visitor.Script(w, r)
		return nil
	case isLoginPath(r.URL.Path):
		a.login(w, r, site)
		return nil
	}
	return admitRequest(w, r, site, func(raw string) (bool, store.SitePrincipal, error) {
		return a.check(r.Context(), site, r.Host, raw, revision)
	}, a.access)
}

func (a *NodeAdmission) call(ctx context.Context, msg nodeRequest) (nodeReply, error) {
	var reply nodeReply
	data, err := json.Marshal(msg)
	if err != nil {
		return reply, err
	}
	data, err = a.link.Call(ctx, data)
	if err != nil {
		return reply, err
	}
	err = json.Unmarshal(data, &reply)
	return reply, err
}

func (a *NodeAdmission) check(ctx context.Context, site store.Site, host, raw string, revision json.RawMessage) (bool, store.SitePrincipal, error) {
	key := nodeSessionKey{site.ID, digest(raw)}
	start := time.Now()
	a.mu.Lock()
	if a.revision != string(revision) {
		a.revision = string(revision)
		a.sessions = make(map[nodeSessionKey]cachedIdentity)
	}
	cached, found := a.sessions[key]
	a.mu.Unlock()
	if found && start.Before(cached.until) {
		return true, cached.principal, nil
	}

	reply, err := a.call(ctx, nodeRequest{Action: "credential", SiteID: site.ID, Host: host, Session: raw})
	if err != nil {
		return false, store.SitePrincipal{}, err
	}
	if reply.Status == http.StatusNotFound {
		return false, store.SitePrincipal{}, errRouteRemoved
	}
	if reply.Status != http.StatusOK || reply.Principal == nil {
		return false, store.SitePrincipal{}, errors.New("invalid credential response from control")
	}
	p := *reply.Principal
	switch reply.State {
	case "allow":
		p.PasswordValue = reply.PasswordValue
		until := start.Add(reply.ValidFor)
		if !time.Now().Before(until) {
			return false, p, sql.ErrNoRows
		}
		a.mu.Lock()
		// Holding an older result after a concurrent check or expiry cannot
		// resurrect a credential at the next revision.
		if a.revision == string(revision) && bytes.Equal(revision, reply.Revision) {
			if len(a.sessions) >= 4096 {
				clear(a.sessions)
			}
			a.sessions[key] = cachedIdentity{principal: p, until: until}
		}
		a.mu.Unlock()
		return true, p, nil
	case "missing":
		return false, p, sql.ErrNoRows
	case "disabled":
		return false, p, store.ErrSitePasswordDisabled
	case "expired":
		return false, p, store.ErrSitePasswordExpired
	case "deny":
		return false, p, nil
	default:
		return false, p, errors.New("invalid credential state from control")
	}
}

var errRouteRemoved = errors.New("gateway site assignment no longer exists")

func (a *NodeAdmission) login(w http.ResponseWriter, r *http.Request, site store.Site) {
	msg := nodeRequest{Action: "login", SiteID: site.ID, Host: r.Host, IP: clientip.FromRequest(r).String(),
		Method: r.Method, URI: r.URL.RequestURI(), ContentType: r.Header.Get("Content-Type"), Origin: r.Header.Get("Origin"), FetchSite: r.Header.Get("Sec-Fetch-Site")}
	msg.Cookies = map[string]string{}
	names := []string{sessionCookie, siteCSRF}
	if r.URL.Path == CallbackPath {
		if state := r.URL.Query().Get("state"); len(state) == 43 {
			names = append(names, "hg_flow_"+state)
		}
	}
	for _, name := range names {
		if c, err := r.Cookie(name); err == nil {
			msg.Cookies[name] = c.Value
		}
	}
	// Only the independent-password handler consumes form data. An arbitrary
	// application POST or an unsupported method never reaches the node RPC.
	mediaType, _, _ := mime.ParseMediaType(msg.ContentType)
	if r.Method == http.MethodPost && r.URL.Path == loginPath && r.Body != nil && mediaType == "application/x-www-form-urlencoded" {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxLoginForm+1))
		if err != nil || len(body) > maxLoginForm {
			visitor.Error(w, site, 400, "无法读取登录表单", "请重新打开站点登录页。")
			return
		}
		msg.Form = body
	}
	reply, err := a.call(r.Context(), msg)
	if err != nil {
		unavailable(w, site, err)
		return
	}
	if reply.Status < 200 || reply.Status > 599 {
		unavailable(w, site, errors.New("invalid site login response"))
		return
	}
	for key, values := range reply.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(reply.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(reply.Body)
	}
}

func (a *NodeAdmission) access(r *http.Request, site store.Site, event audit.Event) {
	msg := nodeRequest{Action: "access", SiteID: site.ID, Host: r.Host, IP: clientip.FromRequest(r).String(),
		Access: &nodeAccess{Result: event.Result, Method: event.Method, Username: event.Username, Reason: event.Reason}}
	switch site.AccessLogMode {
	case "detailed":
		msg.Access.Detailed = true
		msg.Method = r.Method
		msg.URI = r.URL.RequestURI()
	case "brief":
		// Brief mode must not send the actual path or query to the controller.
		msg.Method = "GET"
		msg.URI = "/"
	default:
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if reply, err := a.call(ctx, msg); err != nil || reply.Status != http.StatusNoContent {
		log.Printf("gateway site %d: access audit delivery failed", site.ID)
	}
}
