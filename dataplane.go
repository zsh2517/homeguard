package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"homelab-gateway/internal/clientip"
	"homelab-gateway/internal/store"
	"homelab-gateway/internal/visitor"
)

type dataPlane struct {
	lookup               func(context.Context, string) (store.Site, error)
	allow                func(http.ResponseWriter, *http.Request, store.Site) bool
	verified, unverified *http.Transport
}

func newDataPlane(lookup func(context.Context, string) (store.Site, error), allow func(http.ResponseWriter, *http.Request, store.Site) bool) *dataPlane {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 30 * time.Second
	insecure := transport.Clone()
	insecure.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // Used only for a site explicitly configured for unverified HTTPS.
	return &dataPlane{lookup: lookup, allow: allow, verified: transport, unverified: insecure}
}

func gatewayCookie(name string) bool {
	return name == "gw_control" || strings.HasPrefix(name, "hg_")
}

func (d *dataPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	site, err := d.lookup(ctx, hostname(r.Host))
	cancel()
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !site.Enabled) {
		visitor.Error(w, http.StatusNotFound, "站点不存在", "这个域名没有对应的已启用站点，请确认访问地址。")
		return
	}
	if err != nil {
		visitor.Error(w, http.StatusServiceUnavailable, "站点服务暂时不可用", "请稍后重试。")
		return
	}
	authCtx, finishAuth := context.WithTimeout(r.Context(), 10*time.Second)
	allowed := d.allow(w, r.WithContext(authCtx), site)
	finishAuth()
	if !allowed {
		return
	}

	upstream, err := url.Parse(site.UpstreamURL)
	if err != nil || upstream.Host == "" || (upstream.Scheme != "http" && upstream.Scheme != "https") {
		visitor.Error(w, http.StatusBadGateway, "上游地址无效", "请联系站点管理员检查回源设置。")
		return
	}
	transport := d.verified
	if upstream.Scheme == "https" && site.InsecureSkipVerify {
		transport = d.unverified
	}
	proxy := httputil.ReverseProxy{
		Transport: transport,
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
			visitor.Error(w, http.StatusBadGateway, "无法连接上游", "请稍后重试或联系站点管理员。")
		},
	}
	proxy.ServeHTTP(w, r)
}
