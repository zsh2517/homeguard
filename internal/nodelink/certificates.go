package nodelink

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/metadata"
	"homelab-gateway/internal/store"
)

// A snapshot is a full replacement. Neither the DNS credentials nor the ACME
// account key belong to this interface.
type certificateSource interface {
	NodeCertificates(context.Context, int64) ([]store.NodeCertificate, error)
	ForcedSites(context.Context, int64) ([]int64, error)
}

type challengeKey struct{ domain, token string }

type httpChallenge struct {
	SiteID                 int64
	Domain, Token, KeyAuth string
	Expires                time.Time
}

func (s *Server) ConfigureCertificates(source certificateSource) {
	s.certificates = source
	s.challenges = make(map[challengeKey]httpChallenge)
}

func declares(ctx context.Context, name string) bool {
	values := metadata.ValueFromIncomingContext(ctx, name)
	return len(values) == 1 && values[0] == "true"
}

func (s *Server) loadCertificates(ctx context.Context, id int64, p *session, state *snapshot) error {
	var err error
	state.ForcedSites, err = s.certificates.ForcedSites(ctx, id)
	if err != nil {
		return err
	}
	// Gateways predating HTTP-01 also ignore ForcedSites. Never let an
	// older client serve a redirect-only HTTP route as ordinary traffic.
	if !p.http01 && len(state.ForcedSites) != 0 {
		state.Routes = slices.DeleteFunc(state.Routes, func(r route) bool {
			return slices.Contains(state.ForcedSites, r.Site.ID)
		})
	}
	if p.http01 {
		s.mu.Lock()
		for k, c := range s.challenges {
			if !time.Now().Before(c.Expires) {
				delete(s.challenges, k)
				continue
			}
			for _, r := range state.Routes {
				if r.Site.Enabled && r.Site.ID == c.SiteID && hasOrigin(r.Site, c.Domain) {
					state.Challenges = append(state.Challenges, c)
					break
				}
			}
		}
		s.mu.Unlock()
	}
	if p.wantsTLS && (state.L4 == nil || state.L4.Config.NeedsWebTLS()) {
		state.Certificates, err = s.certificates.NodeCertificates(ctx, id)
	}
	return err
}

func hasOrigin(s store.Site, host string) bool {
	if s.Domain == host {
		return true
	}
	for _, origin := range s.Aliases {
		u, e := url.Parse(origin)
		if e == nil && cleanHost(u.Hostname()) == host {
			return true
		}
	}
	return false
}

// PresentHTTP waits for the active ingress sessions before contacting the CA.
// Old gateways do not implement the challenge handler and cannot count as ready.
func (s *Server) PresentHTTP(ctx context.Context, domain, token, keyAuth string) error {
	domain = cleanHost(domain)
	lookup, ok := s.nodes.(interface {
		SiteByDomain(context.Context, string) (store.Site, error)
		SiteForEdit(context.Context, int64) (store.Site, error)
	})
	if !ok || s.challenges == nil || token == "" || strings.Contains(token, "/") || keyAuth == "" {
		return errors.New("HTTP-01 challenge unavailable")
	}
	byDomain, err := lookup.SiteByDomain(ctx, domain)
	if err != nil {
		return errors.New("HTTP-01 需要域名对应已启用的站点")
	}
	site, err := lookup.SiteForEdit(ctx, byDomain.ID)
	if err != nil || !site.Enabled || !hasOrigin(site, domain) || len(site.NodeIDs) == 0 {
		return errors.New("HTTP-01 需要站点分配有效的入口节点")
	}

	key := challengeKey{domain, token}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range site.NodeIDs {
		p := s.active[id]
		if p == nil || p.revoked || !p.http01 || time.Since(p.seen) >= lease {
			return fmt.Errorf("HTTP-01 入口节点 #%d 离线或不支持挑战", id)
		}
	}
	challenge := httpChallenge{site.ID, domain, token, keyAuth, time.Now().Add(30 * time.Minute)}
	s.challenges[key] = challenge
	s.notifyLocked()
	want := s.generation
	wait, cancel := context.WithTimeout(ctx, lease)
	defer cancel()
	for {
		ready := true
		for _, id := range site.NodeIDs {
			p := s.active[id]
			if p == nil || p.revoked || !p.http01 || p.applied < want || time.Since(p.seen) >= lease {
				ready = false
				break
			}
			if !slices.Contains(p.challenges, challenge) {
				delete(s.challenges, key)
				s.notifyLocked()
				return errors.New("HTTP-01 站点入口已变更")
			}
		}
		if ready {
			s.mu.Unlock()
			latest, err := lookup.SiteForEdit(wait, site.ID)
			s.mu.Lock()
			if err != nil || !latest.Enabled || !hasOrigin(latest, domain) || !slices.Equal(latest.NodeIDs, site.NodeIDs) {
				delete(s.challenges, key)
				s.notifyLocked()
				return errors.New("HTTP-01 站点分配已变更")
			}
			return nil
		}
		changed := s.progress
		s.mu.Unlock()
		select {
		case <-wait.Done():
			s.mu.Lock()
			delete(s.challenges, key)
			s.notifyLocked()
			return errors.New("HTTP-01 等待入口节点确认超时")
		case <-changed:
			s.mu.Lock()
		}
	}
}

func (s *Server) CleanUpHTTP(ctx context.Context, domain, token string) error {
	s.mu.Lock()
	delete(s.challenges, challengeKey{cleanHost(domain), token})
	s.mu.Unlock()
	return s.NotifyAndWait(ctx)
}

func cleanHost(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

func clearPEM(w *snapshot) {
	if w.L4 != nil {
		for _, m := range w.L4.Materials {
			clear(m.Key)
		}
	}
	for i := range w.Certificates {
		clear(w.Certificates[i].Key)
	}
}

func (s *localState) installCertificates(w *snapshot) error {
	if len(w.ForcedSites) > 0 {
		s.forced = make(map[int64]bool)
		for _, id := range w.ForcedSites {
			s.forced[id] = true
		}
	}
	if len(w.Challenges) > 0 {
		s.challenges = make(map[challengeKey]httpChallenge)
		for _, ch := range w.Challenges {
			if site, ok := s.routes[ch.Domain]; ok && site.ID == ch.SiteID {
				s.challenges[challengeKey{ch.Domain, ch.Token}] = ch
			}
		}
	}
	if len(w.Certificates) == 0 {
		return nil
	}
	s.certs = make(map[string]*tls.Certificate)
	for _, c := range w.Certificates {
		var pair tls.Certificate
		var err error
		secretDo(func() { pair, err = tls.X509KeyPair(c.Chain, c.Key) })
		if err != nil || pair.Leaf == nil {
			return errors.New("invalid TLS material in gateway snapshot")
		}
		for _, host := range c.Hosts {
			host = cleanHost(host)
			if site, ok := s.routes[host]; !ok || !site.Enabled {
				continue
			}
			if pair.Leaf.VerifyHostname(host) != nil || s.certs[host] != nil {
				return errors.New("invalid TLS host binding")
			}
			s.certs[host] = &pair
		}
	}
	return nil
}

// EnableTLS opts into receiving private keys on authenticated HTTPS or local
// control connections. Configure it before Run. Session resumption must not
// outlive withdrawal of the corresponding key.
func (c *Client) EnableTLS() *tls.Config {
	c.tlsEnabled = true
	return &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, GetCertificate: c.getCertificate}
}

func (c *Client) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s, err := c.current()
	if err != nil {
		return nil, err
	}
	cert := s.certs[cleanHost(hello.ServerName)]
	now := time.Now()
	if cert == nil || now.Before(cert.Leaf.NotBefore) || !now.Before(cert.Leaf.NotAfter) {
		return nil, errors.New("no active certificate for this server name")
	}
	return cert, nil
}

const httpChallengePrefix = "/.well-known/acme-challenge/"

// HandleHTTPS runs after site lookup and before admission. It consumes only
// live challenge requests, explicit redirects and invalid TLS host bindings.
// upstreamHTTPS is asserted only on forced sites behind a trusted TLS proxy.
func (c *Client) HandleHTTPS(w http.ResponseWriter, r *http.Request, site store.Site) (handled, upstreamHTTPS bool) {
	s, err := c.current()
	if err != nil || s.routes[site.Domain].ID != site.ID || !s.routes[site.Domain].Enabled {
		http.Error(w, "gateway configuration unavailable", http.StatusServiceUnavailable)
		return true, false
	}
	if r.TLS != nil {
		name := cleanHost(r.TLS.ServerName)
		if name != site.Domain || !s.authorizedCertificate(r, name) {
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return true, false
		}
	}
	if strings.HasPrefix(r.URL.Path, httpChallengePrefix) {
		token := strings.TrimPrefix(r.URL.Path, httpChallengePrefix)
		ch, ok := s.challenges[challengeKey{site.Domain, token}]
		if ok && time.Now().Before(ch.Expires) && r.Method == http.MethodGet && r.URL.EscapedPath() == r.URL.Path {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write([]byte(ch.KeyAuth))
			return true, false
		}
		for k := range s.challenges {
			if k.domain == site.Domain {
				http.NotFound(w, r)
				return true, false
			}
		}
	}
	if !s.forced[site.ID] {
		return false, false
	}
	if s.proxy.IsHTTPS(r) {
		return false, true
	}
	origin, err := url.Parse(site.PublicURL)
	if err != nil || origin.Hostname() == "" {
		http.Error(w, "invalid HTTPS origin", http.StatusServiceUnavailable)
		return true, false
	}
	// Preserve a configured external TLS port, never an arbitrary Host port.
	host := origin.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if origin.Scheme == "https" && origin.Port() != "" && origin.Port() != "443" {
		host = origin.Host
	}
	dst := url.URL{Scheme: "https", Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery, ForceQuery: r.URL.ForceQuery}
	http.Redirect(w, r, dst.String(), http.StatusMovedPermanently)
	return true, false
}
