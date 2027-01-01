// Package l4 defines the node's listener policy and ordered TCP routing rules.
// Configuration contains references only. The controller delivers the required
// key material separately on the authenticated node stream.
package l4

import (
	"crypto/tls"
	"crypto/x509"
	"net"

	"homelab-gateway/internal/l4log"
)

// Policy is reported by the local process, never part of an editable Config.
type Policy struct {
	HTTP         string `json:"http"`
	HTTPS        string `json:"https"`
	Control      string `json:"control"`
	MoreHTTP     bool   `json:"more_http"`
	MoreHTTPS    bool   `json:"more_https"`
	AllowedPorts string `json:"allowed_ports"`
	Secure       bool   `json:"secure"`
}

type Config struct {
	Listeners []Listener `json:"listeners"`
}

type Listener struct {
	// Kind is http, https (local sockets) or extra.
	Kind        string   `json:"kind"`
	Address     string   `json:"address"`
	Disabled    bool     `json:"disabled,omitempty"`
	Proxy       string   `json:"proxy,omitempty"` // empty, v1, v2 or auto
	Trusted     []string `json:"trusted,omitempty"`
	WaitMS      int      `json:"wait_ms,omitempty"` // 0 defaults to 3000
	Direct      *Target  `json:"direct,omitempty"`
	Rules       []Rule   `json:"rules,omitempty"`
	TLS         []Rule   `json:"tls,omitempty"`
	Unknown     *Target  `json:"unknown,omitempty"`
	Empty       *Target  `json:"empty,omitempty"`
	TLSFallback *Target  `json:"tls_fallback,omitempty"`
	NoSNI       *Target  `json:"no_sni,omitempty"`
}

type Rule struct {
	Name        string   `json:"name,omitempty"`
	Action      string   `json:"action"` // homeguard-http, homeguard-https, forward, terminate
	Disabled    bool     `json:"disabled,omitempty"`
	Feature     string   `json:"feature,omitempty"` // feature ID
	SNI         string   `json:"sni,omitempty"`     // empty matches any, "-" requires absence
	ALPN        []string `json:"alpn,omitempty"`    // offered in TLS, negotiated in Inner. ["-"] for absent
	Target      *Target  `json:"target,omitempty"`
	Certificate string   `json:"certificate,omitempty"` // server identity for terminate
	Negotiate   []string `json:"negotiate,omitempty"`
	Inner       []Rule   `json:"inner,omitempty"`
	Unknown     *Target  `json:"unknown,omitempty"`
	Empty       *Target  `json:"empty,omitempty"`
}

type Target struct {
	Address    string   `json:"address"`
	Proxy      string   `json:"proxy,omitempty"`
	TLS        bool     `json:"tls,omitempty"`
	ServerName string   `json:"server_name,omitempty"`
	ALPN       []string `json:"alpn,omitempty"`
	ClientCert string   `json:"client_cert,omitempty"`
	Trust      string   `json:"trust,omitempty"`
	Insecure   bool     `json:"insecure,omitempty"`
}

type Feature struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // socks5, http, hex or text
	Value    string `json:"value,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

// Decrypted preserves the identity of the selected branch for every request
// on a persistent HTTP connection, even after buffering the first plaintext.
type Decrypted struct {
	net.Conn
	State       tls.ConnectionState
	Certificate string
	trace       *observedConn
}

// Plan and its maps are immutable after installation.
type Plan struct {
	Config       Config
	Features     map[string]Feature
	Certificates map[string]tls.Certificate
	Trust        map[string]*x509.CertPool
}

// Engine is immutable after publication. Web takes ownership of the connection.
// A non-nil state describes an already decrypted connection, https requests a
// fresh handshake on the original stream with the website's certificate.
type Engine struct {
	Listener      Listener
	Features      map[string]Feature
	Certificates  map[string]tls.Certificate
	Trust         map[string]*x509.CertPool
	Owns          func(sni string) bool
	Reserved      func(sni string) bool
	Web           func(c net.Conn, state *tls.ConnectionState, https bool)
	Log           func(l4log.Entry)
	IsLoop        func(net.Addr) bool
	SharedControl bool
}
