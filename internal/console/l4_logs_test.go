package console

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/l4log"
	"homelab-gateway/internal/store"
)

const logConnection = "e4964a41-0957-4c3f-93db-19443dce7b86"

func TestL4LogFilters(t *testing.T) {
	q := url.Values{
		"node_id": {"3"}, "event": {"close"}, "result": {"error"}, "closed_by": {"upstream"},
		"ip": {"2001:db8::/64"}, "listener": {" :443 "}, "sni": {"svc.test"}, "protocol": {"MQTT"}, "upstream": {"[::1]"},
		"from": {"2026-11-02T19:40"}, "until": {"2026-11-02T19:40"},
		"through": {"123"}, "page_size": {"20"}, "page": {"2"}, "before": {"99"},
	}
	f, err := l4LogFilters(q)
	if err != nil || f.NodeID != 3 || f.Event != "close" || f.Result != "error" || f.ClosedBy != "upstream" ||
		f.IP != "2001:db8::/64" || f.Listener != ":443" || f.SNI != "svc.test" || f.Protocol != "MQTT" || f.Upstream != "[::1]" ||
		f.From.UTC().Hour() != 11 || f.Until.Sub(f.From) != time.Minute || f.ThroughID != 123 || f.PageSize != 20 || f.Page != 2 || f.BeforeID != 99 {
		t.Fatalf("unexpected filters %+v, %v", f, err)
	}
	data := map[string]any{}
	logPages(data, "/l4-logs", q, f.Page, 20, 96, 75, true)
	next, err := url.Parse(data["next"].(string))
	if err != nil || next.Query().Get("before") != "75" || next.Query().Get("page") != "3" || next.Query().Get("through") != "123" ||
		!strings.HasPrefix(data["count_url"].(string), "/l4-logs/count?") || strings.Contains(data["count_url"].(string), "before=") {
		t.Fatalf("bad pagination %v", data)
	}
	for _, bad := range []url.Values{
		{"event": {"open"}}, {"closed_by": {"server"}}, {"result": {"ok"}}, {"node_id": {"-1"}}, {"node_id": {"1", "2"}},
		{"ip": {"bad"}}, {"listener": {"\x00"}}, {"protocol": {"\xff"}}, {"sni": {strings.Repeat("x", 256)}},
		{"connection_id": {"anything"}}, {"connection_id": {"00000000-0000-0000-0000-000000000000"}},
		{"page": {"2"}, "after": {"4"}, "before": {"3"}}, {"from": {"2020-01-02T12:00"}, "until": {"2020-01-01T12:00"}},
	} {
		if _, err := l4LogFilters(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestL4LogMappedIPFilters(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"::ffff:192.0.2.5", "192.0.2.5"},
		{"::ffff:c000:205", "192.0.2.5"},
		{"::ffff:192.0.2.0/120", "192.0.2.0/24"},
		{"::ffff:192.0.2.5/128", "192.0.2.5/32"},
		{"::ffff:0.0.0.0/96", "0.0.0.0/0"},
		{"::ffff:0.0.0.0/95", "::ffff:0.0.0.0/95"},
		{"2001:db8::/120", "2001:db8::/120"},
		{"192.0.2.5", "192.0.2.5"},
	} {
		q := url.Values{"ip": {tc.input}}
		got, err := l4LogFilters(q)
		if err != nil || got.IP != tc.want {
			t.Errorf("four-layer source %q: got %q, want %q, err=%v", tc.input, got.IP, tc.want, err)
		}
		access, err := requestFilters(q)
		if err != nil || access.IP != tc.input {
			t.Errorf("access source changed from %q to %q, err=%v", tc.input, access.IP, err)
		}
	}
}

func TestL4LogExactLookup(t *testing.T) {
	q := url.Values{
		"connection_id": {" " + strings.ToUpper(logConnection) + " "}, "node_id": {"bad"}, "event": {"fallback"},
		"ip": {"invalid"}, "result": {"invalid"}, "from": {"bad"}, "through": {"3"}, "page": {"7"}, "before": {"1"},
	}
	f, err := l4LogFilters(q)
	if err != nil || f.PageSize < 32 || f != (l4log.Filter{ConnectionID: logConnection, Page: 1, PageSize: f.PageSize}) {
		t.Fatalf("connection lookup retained unrelated filters %+v, %v", f, err)
	}
	rows := []l4log.Row{
		{NodeID: 8, Entry: l4log.Entry{ConnectionID: logConnection, Seq: 2}},
		{NodeID: 6, Entry: l4log.Entry{ConnectionID: logConnection, Seq: 2}},
		{NodeID: 8, Entry: l4log.Entry{ConnectionID: logConnection, Seq: 1}},
		{NodeID: 6, Entry: l4log.Entry{ConnectionID: logConnection, Seq: 1}},
	}
	orderConnection(rows)
	for i, r := range rows {
		if r.NodeID != int64(6+(i/2)*2) || r.Seq != (i%2)+1 {
			t.Fatalf("mixed connection sequences %+v", rows)
		}
	}
}

// Supply only the user profile row to the real session check. Any attempt
// to read gateway nodes or logs as a non-administrator fails this test.
type logReaderSession struct {
	driver.Connector
	driver.Conn
	driver.Rows
	done bool
}

func (s *logReaderSession) Connect(context.Context) (driver.Conn, error) { return s, nil }
func (s *logReaderSession) Close() error                                 { return nil }
func (s *logReaderSession) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if !strings.Contains(query, "JOIN control_sessions") {
		return nil, errors.New("unexpected access beyond role check")
	}
	s.done = false
	return s, nil
}
func (*logReaderSession) Columns() []string {
	return []string{"id", "username", "nickname", "role", "enabled", "email", "emails", "groups"}
}
func (s *logReaderSession) Next(dst []driver.Value) error {
	if s.done {
		return io.EOF
	}
	s.done = true
	copy(dst, []driver.Value{int64(9), "reader", "", "user", true, "", []byte("[]"), []byte("[]")})
	return nil
}

func TestL4LogAdminRoutes(t *testing.T) {
	db := sql.OpenDB(&logReaderSession{})
	defer db.Close()
	h, err := New(&store.Store{DB: db}, "https://test.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/l4-logs", "/l4-logs?connection_id=" + logConnection, "/l4-logs/count"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		want := "/login"
		if path != "/l4-logs/count" {
			want += "?continue=" + url.QueryEscape(path)
		}
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("unauthenticated GET %s: %d, %v", path, w.Code, w.Header())
		}
		req.AddCookie(&http.Cookie{Name: store.ControlCookie, Value: strings.Repeat("a", 43)})
		w = httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("ordinary user GET %s: %d", path, w.Code)
		}
	}
}

func TestL4LogTemplateAndRates(t *testing.T) {
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	row := l4log.Row{ID: 55, NodeID: 3, NodeName: "edge", Entry: l4log.Entry{
		ConnectionID: logConnection, Seq: 4, Event: "close", Stage: "inner", Protocol: "mqtt", Started: start, At: start.Add(2 * time.Second),
		Listener: ":443", Peer: "10.0.0.2:1234", Source: "[2001:db8::1]:2000", Rule: "<script>", Upstream: "broker.test:8883",
		ALPN: "mqtt", OfferedALPN: []string{"mqtt", "h2"}, SNI: "service.test", ClosedBy: "client", Result: "closed", Reason: "half_close",
		DurationUS: 2000000, UploadBytes: 4096, DownloadBytes: 1 << 20,
	}}
	closeEntry := presentL4Log(row)
	if closeEntry.UpRate != "2.0 KiB/s" || closeEntry.DownRate != "512.0 KiB/s" || closeEntry.Duration != "2.00 s" {
		t.Fatalf("wrong client rates: %+v", closeEntry)
	}
	row.ID, row.Event, row.Reason = 54, "fallback", "no_match"
	fallback := presentL4Log(row)
	row.ID, row.Event, row.Reason = 53, "detected", "future_reason"
	detected := presentL4Log(row)
	row.ID, row.Event, row.Reason = 52, "connect", ""
	admin := store.User{Role: "admin"}
	data := map[string]any{"user": admin, "section": "l4-logs", "title": "四层日志",
		"filter": l4log.Filter{Page: 1, PageSize: 20}, "events": l4Events, "results": l4Results, "closers": l4Closers,
		"entries": []l4LogEntry{closeEntry, fallback, detected, presentL4Log(row)}}
	w := httptest.NewRecorder()
	if err := renderer.Render(w, 200, "l4-logs.html", data); err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		"审计日志", "访问日志", "四层日志", "href=\"/l4-logs\" aria-current=\"page\"", "快捷时间",
		"href=\"/l4-logs?connection_id=" + logConnection + "\"", "data-copy-target=\"connection-55\"",
		"2026-12-03 10:00:02.000", "edge #3", "value=\"connect\">连接与首判", "value=\"detected\">卸载后识别", "回退", "断开", "无规则匹配", "单向关闭", "future_reason",
		"TLS 卸载后", "broker.test:8883", "service.test", "mqtt, h2", "&lt;script&gt;", "10.0.0.2:1234", "[2001:db8::1]:2000",
		"客户端上传", "客户端下载", "2.0 KiB/s", "512.0 KiB/s", "4096 B", "1048576 B",
	} {
		if !strings.Contains(w.Body.String(), fragment) {
			t.Errorf("missing %q", fragment)
		}
	}
	if strings.Contains(w.Body.String(), "<script>") || strings.Count(w.Body.String(), "客户端上传") != 1 {
		t.Error("unsafe value or traffic metrics rendered for events other than close")
	}
	data["filter"] = l4log.Filter{ConnectionID: logConnection}
	w = httptest.NewRecorder()
	if err := renderer.Render(w, 200, "l4-logs.html", data); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.Body.String(), "audit-filters") || !strings.Contains(w.Body.String(), "class=\"request-record\" open") {
		t.Fatal("UUID lookup displayed extra filters or collapsed final metrics")
	}
	c := console{renderer: renderer}
	for _, path := range []string{"/l4-logs?ip=bad", "/l4-logs?connection_id=not-an-id", "/l4-logs/count?closed_by=bad"} {
		w = httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if strings.Contains(path, "/count") {
			c.logCount(w, r, admin)
		} else {
			c.l4Logs(w, r, admin)
		}
		if w.Code != http.StatusBadRequest {
			t.Errorf("bad filter %s: %d", path, w.Code)
		}
	}
}
