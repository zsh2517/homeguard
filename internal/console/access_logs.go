package console

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"homelab-gateway/internal/accesslog"
	"homelab-gateway/internal/store"
)

func (c console) registerAccessLogs(mux *http.ServeMux) {
	mux.HandleFunc("GET /access-logs", c.authorized(true, c.accessLogs))
	mux.HandleFunc("GET /access-logs/cleanup", c.authorized(true, c.accessLogCleanup))
}

var statusPattern = regexp.MustCompile(`^[1-5](xx|[0-9]{2})$`)
var requestAuthMethods = []auditOption{{"account", "账户"}, {"password", "独立密码"}, {"public", "公开"}}
var requestAuthResults = []auditOption{{"success", "放行"}, {"failure", "未通过"}, {"unavailable", "鉴权异常"}}

func requestFilters(q url.Values) (accesslog.Filter, error) {
	// Dates (including the inclusive final minute), IP networks and pagination
	// deliberately have the same semantics as the audit page.
	a, err := auditFilters(q)
	f := accesslog.Filter{Site: a.Site, IP: a.IP, Username: a.Username, AuthMethod: a.Method, AuthResult: a.Result,
		Method: a.RequestMethod, Path: a.RequestPath, Query: a.RequestQuery, SessionRef: a.SessionRef,
		From: a.From, Until: a.Until, Page: a.Page, ThroughID: a.ThroughID, Status: strings.ToLower(strings.TrimSpace(q.Get("status")))}
	if err != nil {
		return f, err
	}
	if f.Status != "" && !statusPattern.MatchString(f.Status) {
		return f, errors.New("请输入 HTTP 状态码或范围，例如 404 或 4xx。")
	}
	for _, field := range []struct {
		name string
		id   *int64
	}{{"site_id", &f.SiteID}, {"node_id", &f.NodeID}} {
		if raw := q.Get(field.name); raw != "" {
			*field.id, err = strconv.ParseInt(raw, 10, 64)
			if err != nil || *field.id < 1 {
				return f, errors.New("站点和节点 ID 须为正整数。")
			}
		}
	}
	return f, nil
}

func byteSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return strconv.FormatInt(n, 10) + " B"
	}
}

type requestLogEntry struct {
	accesslog.Row
	When, Size, Duration, HeaderTime, Auth, Decision, Explanation, StatusClass string
}

func presentRequest(row accesslog.Row) requestLogEntry {
	out := requestLogEntry{Row: row, When: row.Started.In(auditZone).Format("2006-01-02 15:04:05"),
		Size: byteSize(row.ResponseBytes), Duration: fmt.Sprintf("%.1f ms", float64(row.DurationUS)/1000),
		Auth: auditLabel(requestAuthMethods, row.AuthMethod), Decision: auditLabel(requestAuthResults, row.AuthResult),
		Explanation: auditExplanations[row.Reason]}
	if out.Auth == "" {
		out.Auth = "未验证"
	}
	if out.Explanation == "" {
		out.Explanation = row.Reason
	}
	switch {
	case row.Status >= 500:
		out.StatusClass = "badge-danger"
	case row.Status >= 400:
		out.StatusClass = "badge-warn"
	case row.Status < 300:
		out.StatusClass = "badge-ok"
	}
	if row.Details != nil && row.Details.UpstreamStatus != 0 {
		out.HeaderTime = fmt.Sprintf("%.1f ms", float64(row.Details.HeaderUS)/1000)
	}
	return out
}

func (c console) accessLogs(w http.ResponseWriter, r *http.Request, u store.User) {
	q := r.URL.Query()
	f, err := requestFilters(q)
	data := map[string]any{"user": u, "section": "access-logs", "title": "访问日志", "filter": f,
		"site_id": q.Get("site_id"), "node_id": q.Get("node_id"), "from": q.Get("from"), "until": q.Get("until"),
		"methods": requestAuthMethods, "results": requestAuthResults}
	if err != nil {
		data["error"] = err.Error()
		c.render(w, r, http.StatusBadRequest, "access-logs.html", data)
		return
	}
	rows, more, err := accesslog.List(r.Context(), c.store.DB, f)
	if err != nil {
		dbFailure(w, err)
		return
	}
	if len(rows) > 0 && f.ThroughID == 0 {
		q.Set("through", strconv.FormatInt(rows[0].ID, 10))
	}
	entries := make([]requestLogEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, presentRequest(row))
	}
	data["entries"] = entries
	if f.Page > 1 {
		q.Del("page")
		data["first"] = "/access-logs?" + q.Encode()
		q.Set("page", strconv.Itoa(f.Page-1))
		data["prev"] = "/access-logs?" + q.Encode()
	}
	if more {
		q.Set("page", strconv.Itoa(f.Page+1))
		data["next"] = "/access-logs?" + q.Encode()
	}
	c.render(w, r, http.StatusOK, "access-logs.html", data)
}
