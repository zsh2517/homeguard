package l4log

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func testEntry() Entry {
	now := time.Now()
	return Entry{
		ConnectionID: "b3482a2a-dda6-4226-9280-085f45d1bb35", Seq: 1, At: now, Started: now,
		Event: "connect", Stage: "tls", Result: "unmatched", Reason: "no_sni",
		Listener: "[::]:443", Peer: "[::1]:43210", Source: "192.0.2.7:54321",
	}
}

func TestEntryValidate(t *testing.T) {
	e := testEntry()
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"client", "upstream", "gateway", "unknown"} {
		end := e
		end.Event, end.Result, end.ClosedBy, end.Seq = "close", "closed", actor, 32
		if err := end.Validate(); err != nil {
			t.Errorf("close by %s: %v", actor, err)
		}
	}

	for name, mutate := range map[string]func(*Entry){
		"malformed ID":        func(e *Entry) { e.ConnectionID = "bad-id" },
		"nil ID":              func(e *Entry) { e.ConnectionID = "00000000-0000-0000-0000-000000000000" },
		"noncanonical ID":     func(e *Entry) { e.ConnectionID = strings.ToUpper(e.ConnectionID) },
		"missing sequence":    func(e *Entry) { e.Seq = 0 },
		"excess sequence":     func(e *Entry) { e.Seq = 33 },
		"missing start":       func(e *Entry) { e.Started = time.Time{} },
		"missing timestamp":   func(e *Entry) { e.At = time.Time{} },
		"event":               func(e *Entry) { e.Event = "open" },
		"stage":               func(e *Entry) { e.Stage = "udp" },
		"result":              func(e *Entry) { e.Result = "okay" },
		"free form reason":    func(e *Entry) { e.Reason = "message\r\nforged" },
		"long reason":         func(e *Entry) { e.Reason = strings.Repeat("a", 65) },
		"early close actor":   func(e *Entry) { e.ClosedBy = "client" },
		"missing close actor": func(e *Entry) { e.Event = "close" },
		"invalid close actor": func(e *Entry) { e.Event, e.ClosedBy = "close", "server" },
		"empty listener":      func(e *Entry) { e.Listener = "" },
		"invalid peer":        func(e *Entry) { e.Peer = "example.org:123" },
		"invalid source":      func(e *Entry) { e.Source = "[::1]:65536" },
		"unsafe upstream":     func(e *Entry) { e.Upstream = "upstream\x00:443" },
		"unsafe ALPN":         func(e *Entry) { e.OfferedALPN = []string{"h2", "\xff"} },
		"too many offers":     func(e *Entry) { e.OfferedALPN = make([]string, maxALPN+1) },
		"upload":              func(e *Entry) { e.UploadBytes = -1 },
		"download":            func(e *Entry) { e.DownloadBytes = -1 },
		"duration":            func(e *Entry) { e.DurationUS = -1 },
	} {
		bad := e
		mutate(&bad)
		if bad.Validate() == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestEntryNormalized(t *testing.T) {
	e := testEntry()
	e.SNI = "host\x00\r\n\x1b\xff.example"
	e.ALPN = strings.Repeat("x", 254) + "中"
	e.Protocol = strings.Repeat("a", 361)
	e.Rule = strings.Repeat("b", 513)
	e.OfferedALPN = make([]string, maxALPN+2)
	e.OfferedALPN[0], e.OfferedALPN[1] = "h2", "h\x007"
	e.OfferedALPN[2] = strings.Repeat("y", 256)
	if e.Validate() == nil {
		t.Fatal("accepted raw metadata")
	}
	got := e.Normalized()
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	if got.SNI != "host?????.example" || got.ALPN != strings.Repeat("x", 254)+"?" ||
		len(got.Protocol) != 360 || len(got.Rule) != 512 || len(got.OfferedALPN) != maxALPN ||
		!slices.Equal(got.OfferedALPN[:3], []string{"h2", "h?7", strings.Repeat("y", 255)}) {
		t.Fatalf("unexpected sanitized metadata: %+v", got)
	}
	e.OfferedALPN[0] = "changed"
	if got.OfferedALPN[0] != "h2" || e.OfferedALPN[1] != "h\x007" {
		t.Fatal("normalization modified or retained the connection's ALPN slice")
	}
}

func TestEntryRates(t *testing.T) {
	for _, tt := range []struct {
		duration, upload, download int64
		up, down                   float64
	}{
		{0, 10, 20, 0, 0},
		{-1, 10, 20, 0, 0},
		{1, 2, 3, 2e6, 3e6},
		{1_500_000, 3, 900, 2, 600},
		{2_000_000, 1, 1 << 60, 0.5, 1 << 59},
	} {
		e := Entry{DurationUS: tt.duration, UploadBytes: tt.upload, DownloadBytes: tt.download}
		if up, down := e.UploadRate(), e.DownloadRate(); up != tt.up || down != tt.down {
			t.Errorf("%d µs: rates (%g, %g), want (%g, %g) B/s", tt.duration, up, down, tt.up, tt.down)
		}
	}
}
