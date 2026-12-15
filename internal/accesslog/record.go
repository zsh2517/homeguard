// Package accesslog records completed site requests, separately from
// authentication decisions. Entries intentionally cannot carry raw headers,
// credentials or a request or response body.
package accesslog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"homelab-gateway/internal/clientip"
)

// SessionRef is stable across nodes and remains useful after session expiry.
// The authentication store uses a different digest of this random 256-bit token.
func SessionRef(raw string) string {
	hash := sha256.Sum256([]byte("homeguard.site-log.v1\x00" + raw))
	return hex.EncodeToString(hash[:16])
}

type Entry struct {
	Started                                  time.Time
	IP, Method, Path, Query, Protocol        string
	Status                                   int
	RequestBytes, ResponseBytes, DurationUS  int64
	AuthMethod, AuthResult, Reason, Username string
	PasswordID                               int64
	PasswordName, SessionRef                 string
	UserAgent, Referer                       string
	Details                                  *Details `json:",omitempty"`
}

// Details is a whitelist; never copy arbitrary request/response headers.
type Details struct {
	Upstream                  string
	UpstreamStatus            int
	HeaderUS                  int64
	RequestType, ResponseType string
	Interrupted               bool
}

func clipped(s string, limit int) string {
	if len(s) > limit {
		for limit > 0 && !utf8.RuneStart(s[limit]) {
			limit--
		}
		s = s[:limit]
	}
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 127 {
			return ' '
		}
		return r
	}, s)
	// Don't pin a large request buffer while this entry waits for delivery.
	return strings.Clone(s)
}

var keySeparators = strings.NewReplacer("-", "", "_", "", ".", "")

func sensitive(key string) bool {
	n := keySeparators.Replace(strings.ToLower(key))
	switch n {
	case "key", "code", "state", "sig", "pass", "pwd", "jwt", "authorization", "auth", "sid", "ticket", "continue", "return", "redirect", "redirecturi", "next", "url", "otp", "pin", "accesskey", "authkey", "clientkey", "密码", "邀请码":
		return true
	}
	for _, fragment := range []string{"password", "passwd", "secret", "token", "session", "credential", "signature", "apikey", "cookie", "csrf", "nonce", "invite", "invitation", "bearer", "authorization", "authcode", "accesscode", "privatekey"} {
		if strings.Contains(n, fragment) {
			return true
		}
	}
	return false
}

// Preserve order, duplicate keys and escaping for ordinary parameters. Mask
// likely credential parameters before RPC. Malformed separators are ambiguous.
func maskedQuery(query string) string {
	if len(query) > 8192 || strings.Contains(query, ";") {
		return "[omitted]"
	}
	if query == "" {
		return ""
	}
	parts := strings.Split(query, "&")
	for i, item := range parts {
		name, value, hasValue := strings.Cut(item, "=")
		decoded, err := url.QueryUnescape(name)
		if err != nil || strings.ContainsAny(decoded, "=&?;") {
			return "[omitted]"
		}
		// Do not propagate nested URLs with their own query parameters or
		// credentials, even when the outer key is application-specific.
		v, err := url.QueryUnescape(value)
		if err != nil {
			return "[omitted]"
		}
		nested := strings.Contains(v, "?") && strings.Contains(v, "=")
		userinfo := strings.Contains(v, "://") && strings.Contains(v, "@")
		if hasValue && (sensitive(decoded) || nested || userinfo) {
			parts[i] = name + "=[redacted]"
		}
	}
	return clipped(strings.Join(parts, "&"), 8192)
}

func referer(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	// A referring URL can contain OAuth parameters or embedded credentials.
	return clipped(u.Scheme+"://"+u.Host+u.EscapedPath(), 1024)
}

func contentType(v string) string {
	t, _, _ := mime.ParseMediaType(v)
	return clipped(t, 128)
}

// Sanitize on the gateway before sending and on the controller before storage.
func (e *Entry) sanitize() {
	e.Method = clipped(e.Method, 32)
	e.Protocol = clipped(e.Protocol, 16)
	e.Path = clipped(e.Path, 4096)
	e.Query = maskedQuery(e.Query)
	e.Username = clipped(e.Username, 128)
	e.PasswordName = clipped(e.PasswordName, 256)
	e.AuthMethod = clipped(e.AuthMethod, 32)
	e.AuthResult = clipped(e.AuthResult, 32)
	e.Reason = clipped(e.Reason, 128)
	e.UserAgent = clipped(e.UserAgent, 512)
	e.Referer = referer(e.Referer)
	if ip, err := netip.ParseAddr(e.IP); err != nil || ip.Zone() != "" {
		e.IP = ""
	}
	if len(e.SessionRef) != 32 {
		e.SessionRef = ""
	} else if _, err := hex.DecodeString(e.SessionRef); err != nil {
		e.SessionRef = ""
	}
	if d := e.Details; d != nil {
		d.Upstream = clipped(d.Upstream, 512)
		d.RequestType = contentType(d.RequestType)
		d.ResponseType = contentType(d.ResponseType)
	}
}

type contextKey struct{}

func Current(r *http.Request) *Entry {
	e, _ := r.Context().Value(contextKey{}).(*Entry)
	return e
}

// Only count bytes actually read. An early authorization failure might not
// consume the body at all, and a chunked request has no Content-Length.
type countingBody struct {
	io.ReadCloser
	n atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

type Recorder struct {
	http.ResponseWriter
	Entry
	body *countingBody
	head bool
}

func Observe(w http.ResponseWriter, r *http.Request, start time.Time, detailed bool) (*Recorder, *http.Request) {
	c := &Recorder{ResponseWriter: w, head: r.Method == http.MethodHead, Entry: Entry{
		Started: start, IP: clientip.FromRequest(r).String(), Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery,
		Protocol: r.Proto, UserAgent: r.UserAgent(), Referer: r.Referer(), AuthResult: "unavailable",
	}}
	if c.Path == "" {
		c.Path = "/"
	}
	if detailed {
		c.Details = &Details{RequestType: r.Header.Get("Content-Type")}
	}
	r = r.WithContext(context.WithValue(r.Context(), contextKey{}, &c.Entry))
	if r.Body != nil && r.Body != http.NoBody {
		c.body = &countingBody{ReadCloser: r.Body}
		r.Body = c.body
	}
	return c, r
}

func (c *Recorder) Upstream(resp *http.Response) {
	// ReverseProxy writes a 101 handshake on a hijacked connection. Tunnel
	// traffic is outside the HTTP response and is intentionally not counted.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		c.Status = resp.StatusCode
	}
	if d := c.Details; d != nil {
		d.UpstreamStatus = resp.StatusCode
		d.HeaderUS = time.Since(c.Started).Microseconds()
	}
}

func (c *Recorder) Finish(cancelled bool) Entry {
	if c.Status == 0 {
		if cancelled {
			c.Status = 499
		} else {
			c.Status = http.StatusInternalServerError
		}
	}
	c.DurationUS = time.Since(c.Started).Microseconds()
	if c.body != nil {
		c.RequestBytes = c.body.n.Load()
	}
	if d := c.Details; d != nil {
		d.Interrupted = d.Interrupted || cancelled
		d.ResponseType = c.Header().Get("Content-Type")
	}
	c.sanitize()
	return c.Entry
}

// ResponseController walks Unwrap for flushing, deadlines and upgrades.
func (c *Recorder) Unwrap() http.ResponseWriter { return c.ResponseWriter }
func (c *Recorder) WriteHeader(status int) {
	if c.Status == 0 && (status >= 200 || status == 101) {
		c.Status = status
	}
	c.ResponseWriter.WriteHeader(status)
}
func (c *Recorder) Write(p []byte) (int, error) {
	if c.Status == 0 {
		c.Status = http.StatusOK
	}
	n, err := c.ResponseWriter.Write(p)
	if err != nil && c.Details != nil {
		c.Details.Interrupted = true
	}
	if !c.head {
		c.ResponseBytes += int64(n)
	}
	return n, err
}
