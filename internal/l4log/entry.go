// Package l4log contains connection events. It deliberately has no request,
// user, payload or credential fields and is independent of HTTP logging.
package l4log

import (
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const BatchLimit = 64
const maxALPN = 16

type Entry struct {
	ConnectionID  string    `json:"connection_id"`
	Seq           int       `json:"seq"`
	At            time.Time `json:"at"`
	Started       time.Time `json:"started"`
	Event         string    `json:"event"`
	Stage         string    `json:"stage"`
	Protocol      string    `json:"protocol"`
	Result        string    `json:"result"`
	Reason        string    `json:"reason"`
	Listener      string    `json:"listener"`
	Peer          string    `json:"peer"`
	Source        string    `json:"source"`
	SNI           string    `json:"sni"`
	OfferedALPN   []string  `json:"offered_alpn"`
	ALPN          string    `json:"alpn"`
	Rule          string    `json:"rule"`
	Upstream      string    `json:"upstream"`
	ClosedBy      string    `json:"closed_by"`
	UploadBytes   int64     `json:"upload_bytes"`
	DownloadBytes int64     `json:"download_bytes"`
	DurationUS    int64     `json:"duration_us"`
}

// Rates use the entire wall time observed by the node, including detection,
// handshakes and the response after a half-close. Counters are cumulative.
func (e Entry) rate(n int64) float64 {
	if e.DurationUS <= 0 {
		return 0
	}
	return float64(n) * 1e6 / float64(e.DurationUS)
}
func (e Entry) UploadRate() float64   { return e.rate(e.UploadBytes) }
func (e Entry) DownloadRate() float64 { return e.rate(e.DownloadBytes) }

func bounded(v string, n int) string {
	if len(v) > n {
		v = v[:n]
	}
	if !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0 {
		v = strings.Map(func(r rune) rune {
			if r == utf8.RuneError || unicode.IsControl(r) {
				return '?'
			}
			return r
		}, v)
	}
	return v
}

// Keep potentially untrusted ClientHello metadata bounded before queueing.
// Copy the offered list because it may be owned by an active connection.
func (e Entry) Normalized() Entry {
	e.SNI = bounded(e.SNI, 255)
	e.ALPN = bounded(e.ALPN, 255)
	e.Protocol = bounded(e.Protocol, 360)
	e.Rule = bounded(e.Rule, 512)
	if len(e.OfferedALPN) > 0 {
		list := make([]string, min(maxALPN, len(e.OfferedALPN)))
		for i := range list {
			list[i] = bounded(e.OfferedALPN[i], 255)
		}
		e.OfferedALPN = list
	}
	return e
}

var errInvalid = errors.New("invalid L4 event")

func (e Entry) Validate() error {
	id, err := uuid.Parse(e.ConnectionID)
	if err != nil || id == uuid.Nil || id.String() != e.ConnectionID || e.Seq < 1 || e.Seq > 32 ||
		e.At.IsZero() || e.Started.IsZero() || e.At.Year() < 1 || e.Started.Year() < 1 ||
		e.UploadBytes < 0 || e.DownloadBytes < 0 || e.DurationUS < 0 {
		return errInvalid
	}
	switch e.Event {
	case "connect", "detected", "fallback":
		if e.ClosedBy != "" {
			return errInvalid
		}
	case "close":
		switch e.ClosedBy {
		case "client", "upstream", "gateway", "unknown":
		default:
			return errInvalid
		}
	default:
		return errInvalid
	}
	switch e.Stage {
	case "proxy", "tcp", "tls", "inner", "web":
	default:
		return errInvalid
	}
	switch e.Result {
	case "direct", "matched", "unmatched", "empty", "incomplete", "invalid", "closed", "error":
	default:
		return errInvalid
	}
	if len(e.Reason) > 64 {
		return errInvalid
	}
	for _, r := range e.Reason {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return errInvalid
		}
	}
	for _, s := range []string{e.Peer, e.Source} {
		if _, err := netip.ParseAddrPort(s); err != nil || len(s) > 320 || bounded(s, 320) != s {
			return errInvalid
		}
	}
	if e.Listener == "" || bounded(e.Listener, 320) != e.Listener || bounded(e.Upstream, 320) != e.Upstream || bounded(e.Protocol, 360) != e.Protocol ||
		bounded(e.Rule, 512) != e.Rule || bounded(e.SNI, 255) != e.SNI || bounded(e.ALPN, 255) != e.ALPN || len(e.OfferedALPN) > maxALPN {
		return errInvalid
	}
	for _, v := range e.OfferedALPN {
		if bounded(v, 255) != v {
			return errInvalid
		}
	}
	return nil
}
