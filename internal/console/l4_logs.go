package console

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"homelab-gateway/internal/l4log"
	"homelab-gateway/internal/logquery"
	"homelab-gateway/internal/store"
)

func (c console) registerL4Logs(mux *http.ServeMux) {
	mux.HandleFunc("GET /l4-logs", c.authorized(true, c.l4Logs))
	mux.HandleFunc("GET /l4-logs/count", c.authorized(true, c.logCount))
}

var l4Events = []auditOption{{"connect", "连接与首判"}, {"detected", "卸载后识别"}, {"fallback", "回退"}, {"close", "断开"}}
var l4Stages = []auditOption{{"proxy", "PROXY protocol"}, {"tcp", "TCP"}, {"tls", "TLS"}, {"inner", "TLS 卸载后"}, {"web", "网站网关"}}
var l4Results = []auditOption{
	{"direct", "直转"}, {"matched", "已匹配"}, {"unmatched", "未匹配"}, {"empty", "无首包"},
	{"incomplete", "不完整"}, {"invalid", "无效"}, {"closed", "已关闭"}, {"error", "错误"},
}
var l4Closers = []auditOption{{"client", "客户端"}, {"upstream", "上游"}, {"gateway", "网关"}, {"unknown", "未知"}}
var l4Reasons = map[string]string{
	"empty_timeout": "无首包超时", "no_match": "无规则匹配", "no_sni": "无 SNI", "no_route": "无可用去向",
	"invalid_proxy": "PROXY 头无效", "invalid_handshake": "握手无效", "invalid_prefix": "首包前缀无效",
	"incomplete": "首包或握手不完整", "timeout": "超时", "eof": "读到 EOF", "half_close": "单向关闭",
	"read_error": "读取失败", "write_error": "写入失败", "io_error": "传输失败", "cancelled": "已取消",
	"policy": "策略拒绝", "certificate": "证书不可用", "tls_handshake": "TLS 握手失败",
	"upstream_tls": "回源 TLS 握手失败", "dial": "上游连接失败", "loop": "回源循环",
	"proxy_write": "发送 PROXY 头失败", "web_handoff": "交给网站网关", "web_closed": "网站连接结束",
	"forward": "转发", "passthrough": "TLS 透传", "terminate": "TLS 卸载",
}

func l4LogFilters(q url.Values) (l4log.Filter, error) {
	// A connection is its own lookup. Never hide part of its lifecycle behind
	// an old time window, pagination cursor, node or event filter.
	if raw := strings.TrimSpace(q.Get("connection_id")); raw != "" {
		id, err := uuid.Parse(raw)
		f := l4log.Filter{ConnectionID: strings.ToLower(raw), Page: 1, PageSize: slices.Max(logquery.PageSizes)}
		if err != nil || id == uuid.Nil || id.String() != f.ConnectionID {
			return f, errors.New("请输入完整的连接 UUID。")
		}
		return f, nil
	}
	// Keep the same IP, inclusive end minute and pagination semantics as
	// the access log, without interpreting HTTP-only filters.
	common := make(url.Values)
	for _, key := range []string{"ip", "node_id", "from", "until", "page", "page_size", "through", "before", "after"} {
		if q.Has(key) {
			common[key] = q[key]
		}
	}
	a, err := auditFilters(common)
	f := l4log.Filter{
		IP: a.IP, From: a.From, Until: a.Until, BeforeID: a.BeforeID, AfterID: a.AfterID,
		ThroughID: a.ThroughID, Page: a.Page, PageSize: a.PageSize,
		Event: q.Get("event"), ClosedBy: q.Get("closed_by"), Result: q.Get("result"),
		Protocol: strings.TrimSpace(q.Get("protocol")), Listener: strings.TrimSpace(q.Get("listener")),
		SNI: strings.TrimSpace(q.Get("sni")), Upstream: strings.TrimSpace(q.Get("upstream")),
	}
	if len(a.Selection.NodeIDs) > 1 {
		return f, errors.New("请一次选择一个网关节点。")
	}
	if len(a.Selection.NodeIDs) == 1 {
		f.NodeID = a.Selection.NodeIDs[0]
	}
	if err != nil {
		return f, err
	}
	// l4log indexes mapped peers as IPv4. A prefix shorter than /96
	// extends outside the mapped range and must stay an IPv6 network.
	if ip, err := netip.ParseAddr(f.IP); err == nil && ip.Is4In6() {
		f.IP = ip.Unmap().String()
	} else if p, err := netip.ParsePrefix(f.IP); err == nil && p.Addr().Is4In6() && p.Bits() >= 96 {
		f.IP = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).String()
	}
	for _, field := range []struct {
		value   string
		choices []auditOption
	}{{f.Event, l4Events}, {f.Result, l4Results}, {f.ClosedBy, l4Closers}} {
		if field.value != "" && !slices.ContainsFunc(field.choices, func(o auditOption) bool { return o.Value == field.value }) {
			return f, errors.New("请选择有效的事件、结果或关闭方。")
		}
	}
	for _, field := range []struct {
		value string
		limit int
	}{{f.Listener, 320}, {f.Upstream, 320}, {f.SNI, 255}, {f.Protocol, 360}} {
		if len(field.value) > field.limit || !utf8.ValidString(field.value) || strings.IndexFunc(field.value, unicode.IsControl) >= 0 {
			return f, errors.New("监听地址、上游地址、SNI 或协议过长或含有无效字符。")
		}
	}
	return f, nil
}

type l4LogEntry struct {
	l4log.Row
	When, Start, Client, Offered, Badge                                          string
	EventLabel, StageLabel, ProtocolLabel, ClosedLabel, ResultLabel, ReasonLabel string
	Upload, Download, UpRate, DownRate, Duration                                 string
}

func l4ByteRate(rate float64) string {
	units := [...]string{"B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"}
	i := 0
	for rate >= 1024 && i < len(units)-1 {
		rate /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", rate, units[i])
}

func presentL4Log(row l4log.Row) l4LogEntry {
	const format = "2006-01-02 15:04:05.000"
	e := l4LogEntry{Row: row, When: row.At.In(auditZone).Format(format), Start: row.Started.In(auditZone).Format(format),
		Client: cmp.Or(row.Source, row.Peer), Offered: strings.Join(row.OfferedALPN, ", "),
		EventLabel: auditLabel(l4Events, row.Event), StageLabel: auditLabel(l4Stages, row.Stage),
		ClosedLabel: auditLabel(l4Closers, row.ClosedBy), ResultLabel: auditLabel(l4Results, row.Result),
		ReasonLabel: cmp.Or(l4Reasons[row.Reason], row.Reason)}
	e.ProtocolLabel = cmp.Or(row.Protocol, e.StageLabel)
	switch {
	case row.Result == "invalid" || row.Result == "error":
		e.Badge = "badge-danger"
	case row.Event == "fallback" || row.Result == "incomplete":
		e.Badge = "badge-warn"
	case row.Result == "matched" || row.Result == "direct":
		e.Badge = "badge-ok"
	}
	if row.Event == "close" {
		e.Duration = fmt.Sprintf("%.1f ms", float64(row.DurationUS)/1000)
		if row.DurationUS >= 1000000 {
			e.Duration = fmt.Sprintf("%.2f s", float64(row.DurationUS)/1000000)
		}
		e.Upload, e.Download = byteSize(row.UploadBytes), byteSize(row.DownloadBytes)
		e.UpRate, e.DownRate = l4ByteRate(row.UploadRate()), l4ByteRate(row.DownloadRate())
	}
	return e
}

func orderConnection(rows []l4log.Row) {
	// UUIDs are reported by independent nodes. Preserve their separate
	// sequence counters even if two of them supply the same UUID.
	slices.SortFunc(rows, func(a, b l4log.Row) int {
		return cmp.Or(cmp.Compare(a.NodeID, b.NodeID), cmp.Compare(a.Seq, b.Seq))
	})
}

func (c console) l4Logs(w http.ResponseWriter, r *http.Request, u store.User) {
	q := r.URL.Query()
	f, err := l4LogFilters(q)
	data := map[string]any{
		"user": u, "section": "l4-logs", "title": "四层日志", "filter": f,
		"events": l4Events, "results": l4Results, "closers": l4Closers,
		"from": q.Get("from"), "until": q.Get("until"), "page_sizes": logquery.PageSizes,
	}
	if f.ConnectionID == "" && c.store != nil && c.store.DB != nil {
		nodes, e := c.store.GatewayNodes(r.Context())
		if e != nil {
			dbFailure(w, e)
			return
		}
		if f.NodeID != 0 && !slices.ContainsFunc(nodes, func(n store.GatewayNode) bool { return n.ID == f.NodeID }) {
			nodes = append(nodes, store.GatewayNode{ID: f.NodeID, Name: "历史节点"})
		}
		data["nodes"] = nodes
	}
	if err != nil {
		data["error"] = err.Error()
		c.render(w, r, http.StatusBadRequest, "l4-logs.html", data)
		return
	}
	if f.Page > 1 && f.ThroughID == 0 {
		if err = c.store.DB.QueryRowContext(r.Context(), "SELECT COALESCE(MAX(id),0) FROM l4_logs").Scan(&f.ThroughID); err != nil {
			dbFailure(w, err)
			return
		}
		q.Set("through", strconv.FormatInt(f.ThroughID, 10))
	}
	rows, more, err := l4log.List(r.Context(), c.store.DB, f)
	if err != nil {
		dbFailure(w, err)
		return
	}
	if f.ConnectionID != "" {
		// There can be at most 32 events per node and UUID. Use keyset
		// pagination for the rare case where many nodes reused an ID.
		for more {
			f.BeforeID = rows[len(rows)-1].ID
			var next []l4log.Row
			next, more, err = l4log.List(r.Context(), c.store.DB, f)
			if err != nil {
				dbFailure(w, err)
				return
			}
			rows = append(rows, next...)
		}
		orderConnection(rows)
	} else {
		var newest, oldest int64
		if len(rows) > 0 {
			newest, oldest = rows[0].ID, rows[len(rows)-1].ID
			if f.ThroughID == 0 && f.Page == 1 {
				q.Set("through", strconv.FormatInt(newest, 10))
			}
		}
		logPages(data, "/l4-logs", q, f.Page, len(rows), newest, oldest, more)
	}
	entries := make([]l4LogEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, presentL4Log(row))
	}
	data["entries"] = entries
	c.render(w, r, http.StatusOK, "l4-logs.html", data)
}
