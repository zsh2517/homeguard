package main

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/store"
)

func proxyForTest(site *store.Site) *dataPlane {
	return newDataPlane(func(context.Context, string) (store.Site, error) { return *site, nil }, func(http.ResponseWriter, *http.Request, store.Site) *store.SitePrincipal {
		return &store.SitePrincipal{Method: "anonymous"}
	}, nil)
}

func TestProxyPreservesRequestAndFiltersGatewayCookies(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "data" || r.Method != "PATCH" || r.URL.EscapedPath() != "/base/doc%2Fid" || r.URL.RawQuery != "a=1&a=2" {
			t.Errorf("upstream request %s %s body %q", r.Method, r.URL, body)
		}
		if got := r.Header.Get("Cookie"); got != "application=123" {
			t.Errorf("upstream cookies %q", got)
		}
		if r.Header.Get("X-Forwarded-Host") != "nas.test" || r.Header.Get("X-Forwarded-Proto") != "http" {
			t.Error("upstream did not receive gateway forwarding headers")
		}
		http.SetCookie(w, &http.Cookie{Name: "hg_session", Value: "invalid"})
		http.SetCookie(w, &http.Cookie{Name: "gw_control", Value: "invalid"})
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte("received"))
	}))
	defer upstream.Close()
	site := store.Site{Enabled: true, UpstreamURL: upstream.URL + "/base"}
	r := httptest.NewRequest("PATCH", "http://nas.test/doc%2Fid?a=1&a=2", strings.NewReader("data"))
	r.Header.Set("Cookie", "hg_session=123; application=123; gw_control=123")
	w := httptest.NewRecorder()
	proxyForTest(&site).ServeHTTP(w, r)
	if w.Code != 201 || w.Body.String() != "received" {
		t.Fatalf("response %d %q", w.Code, w.Body)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "theme" {
		t.Fatalf("downstream cookies %v", cookies)
	}
}

func TestSiteTLSVerification(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer upstream.Close()
	site := store.Site{Enabled: true, UpstreamURL: upstream.URL}
	data := proxyForTest(&site)
	check := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		data.ServeHTTP(w, httptest.NewRequest("GET", "http://nas.test/", nil))
		if w.Code != want {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
	}
	check(502)
	site.InsecureSkipVerify = true
	check(204)
	site.InsecureSkipVerify = false
	check(502)
	data.verified.TLSClientConfig = upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	check(204)
}

func TestLookupFailureDoesNotForward(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{{sql.ErrNoRows, 404}, {errors.New("unavailable"), 503}} {
		d := newDataPlane(func(context.Context, string) (store.Site, error) { return store.Site{}, tc.err }, func(http.ResponseWriter, *http.Request, store.Site) *store.SitePrincipal {
			t.Fatal("unexpected authorization")
			return nil
		}, nil)
		w := httptest.NewRecorder()
		d.ServeHTTP(w, httptest.NewRequest("GET", "http://unknown.test/", nil))
		if w.Code != tc.want {
			t.Errorf("got %d, want %d", w.Code, tc.want)
		}
	}
}

func TestProxyForwardsUpgradedConnection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test-echo\r\n\r\n")
		rw.Flush()
		line, err := rw.ReadString('\n')
		if err != nil {
			t.Error(err)
			return
		}
		fmt.Fprint(rw, line)
		rw.Flush()
	}))
	defer upstream.Close()
	site := store.Site{Enabled: true, UpstreamURL: upstream.URL, RequestLogMode: "detailed"}
	data := proxyForTest(&site)
	records := make(chan accesslog.Entry, 1)
	data.requestLog = func(_ int64, _ string, e accesslog.Entry) { records <- e }
	gateway := httptest.NewServer(data)
	defer gateway.Close()
	u, _ := url.Parse(gateway.URL)
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET /stream HTTP/1.1\r\nHost: nas.test\r\nConnection: Upgrade\r\nUpgrade: test-echo\r\n\r\n")
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	fmt.Fprintln(conn, "ping")
	line, err := reader.ReadString('\n')
	if err != nil || line != "ping\n" {
		t.Fatalf("echo %q: %v", line, err)
	}
	_ = conn.Close()
	select {
	case e := <-records:
		if e.Status != 101 || e.ResponseBytes != 0 || e.Details == nil || e.Details.UpstreamStatus != 101 {
			t.Fatal("upgrade or tunnel byte accounting failed", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upgraded request was not logged after tunnel close")
	}
}

func TestProxyHostModesOverTLS(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%s|%s", r.Host, r.TLS.ServerName, r.Header.Get("X-Forwarded-Host"))
	}))
	defer upstream.Close()
	originName := upstream.Certificate().DNSNames[0]
	authority := net.JoinHostPort(originName, "8443")
	const incoming = "app.home.arpa:18448"
	const custom = "tenant.home.arpa:9000"
	for _, tc := range []struct{ name, mode, upstreamHost, requestHost, want, wantSNI string }{
		{"upstream", "upstream", authority, incoming, authority, originName},
		{"request", "request", authority, incoming, incoming, originName},
		{"custom", "custom", authority, incoming, custom, originName},
		{"upstream without port", "upstream_no_port", authority, incoming, originName, originName},
		{"request without port", "request_no_port", authority, incoming, "app.home.arpa", originName},
		{"upstream already portless", "upstream_no_port", originName, incoming, originName, originName},
		{"request already portless", "request_no_port", authority, "Site.Home", "Site.Home", originName},
		{"IPv6 upstream", "upstream_no_port", "[::1]:8443", incoming, "[::1]", ""},
		{"IPv6 request", "request_no_port", authority, "[2001:db8::1]:18448", "[2001:db8::1]", originName},
		{"portless IPv6", "request_no_port", authority, "[2001:db8::2]", "[2001:db8::2]", originName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := store.Site{Enabled: true, UpstreamURL: "https://" + tc.upstreamHost, UpstreamHostMode: tc.mode, UpstreamHost: custom}
			data := proxyForTest(&site)
			defer data.verified.CloseIdleConnections()
			data.verified.TLSClientConfig = upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			dialTarget := tc.upstreamHost
			if _, _, err := net.SplitHostPort(dialTarget); err != nil {
				dialTarget += ":443"
			}
			data.verified.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != dialTarget {
					return nil, fmt.Errorf("unexpected dial target %s", addr)
				}
				return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
			}
			w := httptest.NewRecorder()
			data.ServeHTTP(w, httptest.NewRequest("GET", "http://"+tc.requestHost+"/", nil))
			if got, want := w.Body.String(), tc.want+"|"+tc.wantSNI+"|"+tc.requestHost; w.Code != 200 || got != want {
				t.Errorf("got %d %q, want 200 %q", w.Code, got, want)
			}
		})
	}
}
