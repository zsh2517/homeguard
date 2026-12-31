package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/clientip"
	"homelab-gateway/internal/identity"
	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/visitor"
)

type dataPlane struct {
	control              http.Handler
	fallbackVia          string
	httpFallback         func(*http.Request, string) string
	handleHTTPS          func(http.ResponseWriter, *http.Request, store.Site) (handled, upstreamHTTPS bool)
	requestLog           func(int64, string, accesslog.Entry)
	lookup               func(context.Context, string) (store.Site, error)
	admit                func(http.ResponseWriter, *http.Request, store.Site) *store.SitePrincipal
	identityKey          func(context.Context, store.Site) (string, error)
	verified, unverified *http.Transport
}

func newDataPlane(lookup func(context.Context, string) (store.Site, error), admit func(http.ResponseWriter, *http.Request, store.Site) *store.SitePrincipal, identityKey func(context.Context, store.Site) (string, error)) *dataPlane {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 30 * time.Second
	insecure := transport.Clone()
	insecure.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // Used only for a site explicitly configured for unverified HTTPS.
	return &dataPlane{
		lookup: lookup, admit: admit, identityKey: identityKey, verified: transport, unverified: insecure,
		fallbackVia: "1.1 hg-" + rand.Text(),
	}
}

func gatewayCookie(name string) bool {
	return name == "gw_control" || strings.HasPrefix(name, "hg_")
}

func (d *dataPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	domain := hostname(r.Host)
	site, err := d.lookup(ctx, domain)
	cancel()
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !site.Enabled) {
		// Only a genuine route miss on a plaintext request is eligible.
		// Never forward a decrypted request with mismatched Host and SNI.
		if errors.Is(err, sql.ErrNoRows) && r.TLS == nil && r.Method != http.MethodConnect &&
			d.httpFallback != nil && domain != "" && store.ValidHTTPAuthority(r.Host) {
			if origin := d.httpFallback(r, domain); origin != "" {
				// Detect a route back to this process, even through another
				// proxy or a DNS alias. A different gateway has its own Via ID.
				for _, via := range r.Header.Values("Via") {
					if strings.Contains(via, d.fallbackVia) {
						visitor.Error(w, store.Site{}, http.StatusBadGateway, "回退地址形成循环", "请检查节点的 HTTP 回退地址。")
						return
					}
				}
				r = r.Clone(r.Context())
				r.Header.Add("Via", d.fallbackVia)
				target := store.Site{UpstreamURL: origin, UpstreamHostMode: "request"}
				d.forward(w, r, target, store.SitePrincipal{}, "", nil, false)
				return
			}
		}
		visitor.Error(w, store.Site{}, http.StatusNotFound, "站点不存在", "这个域名没有对应的已启用站点，请确认访问地址。")
		return
	}
	if err != nil {
		visitor.Error(w, store.Site{}, http.StatusServiceUnavailable, "站点服务暂时不可用", "请稍后重试。")
		return
	}
	// The built-in route never participates in site authentication or the
	// reverse proxy's cookie filtering. Only a co-located SELF may serve it.
	if site.IsControl && d.control == nil {
		http.Error(w, "local controller unavailable", http.StatusServiceUnavailable)
		return
	}
	var upstreamHTTPS bool
	if d.handleHTTPS != nil {
		var handled bool
		handled, upstreamHTTPS = d.handleHTTPS(w, r, site)
		if handled {
			return
		}
	}
	var recorder *accesslog.Recorder
	// Native gRPC streams need the original HTTP/2 writer and are not web
	// visits. Excluding them also keeps log delivery out of its own queue.
	loggable := !identity.IsGatewayEndpoint(r.URL.Path)
	if site.IsControl {
		loggable = !strings.HasPrefix(r.URL.Path, nodelink.ServicePrefix)
	}
	if d.requestLog != nil && (site.RequestLogMode == "basic" || site.RequestLogMode == "detailed") && loggable {
		recorder, r = accesslog.Observe(w, r, started, site.RequestLogMode == "detailed")
		w = recorder
		defer func() {
			d.requestLog(site.ID, r.Host, recorder.Finish(r.Context().Err() != nil))
		}()
	}
	if site.IsControl {
		if recorder != nil {
			// Login callbacks, invitations and console searches can carry
			// private values even under unrecognized query parameter names.
			recorder.Query, recorder.Referer = "", ""
			recorder.AuthMethod, recorder.AuthResult = "public", "success"
		}
		d.control.ServeHTTP(w, r)
		return
	}
	authCtx, finishAuth := context.WithTimeout(r.Context(), 10*time.Second)
	principal := d.admit(w, r.WithContext(authCtx), site)
	if principal == nil {
		finishAuth()
		return
	}
	if recorder != nil {
		recorder.PasswordID, recorder.PasswordName = principal.PasswordID, principal.PasswordName
	}
	var sharedKey string
	if headers := site.IdentityHeaders; headers != nil && headers.Enabled && headers.HasKey {
		sharedKey, err = d.identityKey(authCtx, site)
		if err != nil || sharedKey == "" {
			finishAuth()
			visitor.Error(w, site, http.StatusServiceUnavailable, "身份传递暂时不可用", "请联系站点管理员检查身份请求头密钥。")
			return
		}
	}
	finishAuth()
	d.forward(w, r, site, *principal, sharedKey, recorder, upstreamHTTPS)
}

func (d *dataPlane) forward(w http.ResponseWriter, r *http.Request, site store.Site, principal store.SitePrincipal, sharedKey string, recorder *accesslog.Recorder, upstreamHTTPS bool) {
	upstream, err := url.Parse(site.UpstreamURL)
	if err != nil || upstream.Host == "" || (upstream.Scheme != "http" && upstream.Scheme != "https") {
		visitor.Error(w, site, http.StatusBadGateway, "上游地址无效", "请联系站点管理员检查回源设置。")
		return
	}
	if recorder != nil && recorder.Details != nil {
		recorder.Details.Upstream = upstream.Host
	}
	transport := d.verified
	if upstream.Scheme == "https" && site.InsecureSkipVerify {
		transport = d.unverified
	}
	proxy := httputil.ReverseProxy{
		Transport: identityTransport{next: transport, site: site, principal: principal, key: sharedKey},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(upstream)
			switch site.UpstreamHostMode {
			case "upstream_no_port":
				p.Out.Host = store.HostWithoutPort(upstream.Host)
			case "request":
				p.Out.Host = p.In.Host
			case "request_no_port":
				p.Out.Host = store.HostWithoutPort(p.In.Host)
			case "custom":
				p.Out.Host = site.UpstreamHost
			}
			p.SetXForwarded()
			if upstreamHTTPS {
				p.Out.Header.Set("X-Forwarded-Proto", "https")
			}
			if addr := clientip.FromRequest(p.In); addr.IsValid() {
				p.Out.Header.Set("X-Forwarded-For", addr.String())
			} else {
				p.Out.Header.Del("X-Forwarded-For")
			}
			// Only the canonical forwarding chain goes to the upstream.
			for _, name := range []string{"X-Real-IP", "CF-Connecting-IP", "CF-Connecting-IPv6", "CF-Pseudo-IPv4", "True-Client-IP"} {
				p.Out.Header.Del(name)
			}
			p.Out.Header.Del("Cookie")
			for _, c := range p.In.Cookies() {
				if !gatewayCookie(c.Name) {
					p.Out.AddCookie(c)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if recorder != nil {
				recorder.Upstream(resp)
			}
			// The synthetic HTTP fallback target has no site policy. Match
			// ordinary requests before the upstream's base path was added.
			if site.Enabled {
				applyResponseCachePolicy(resp, r, site.CacheRuleFor(r.URL))
			}
			cookies := resp.Header.Values("Set-Cookie")
			resp.Header.Del("Set-Cookie")
			for _, cookie := range cookies {
				name, _, ok := strings.Cut(cookie, "=")
				if ok && !gatewayCookie(strings.TrimSpace(name)) {
					resp.Header.Add("Set-Cookie", cookie)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			visitor.Error(w, site, http.StatusBadGateway, "无法连接上游", "请稍后重试或联系站点管理员。")
		},
	}
	proxy.ServeHTTP(w, r)
}
