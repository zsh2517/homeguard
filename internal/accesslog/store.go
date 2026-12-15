package accesslog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const BatchLimit = 32

// BatchJSON validates and sanitizes node payloads before the controller
// submits a single batch INSERT. The query enforces the current site policy.
func BatchJSON(entries []Entry) ([]byte, error) {
	if len(entries) < 1 || len(entries) > BatchLimit {
		return nil, errors.New("invalid request log batch size")
	}
	for i := range entries {
		e := &entries[i]
		e.sanitize()
		if e.Started.IsZero() || e.Status < 100 || e.Status > 599 || e.RequestBytes < 0 || e.ResponseBytes < 0 || e.DurationUS < 0 || !strings.HasPrefix(e.Path, "/") {
			return nil, errors.New("invalid request log entry")
		}
	}
	return json.Marshal(entries)
}

type Filter struct {
	Site, IP, Username, AuthMethod, AuthResult, Method, Path, Query, SessionRef, Status string
	From, Until                                                                         time.Time
	SiteID, NodeID, ThroughID                                                           int64
	Page                                                                                int
}

type Row struct {
	Entry
	ID, SiteID, NodeID int64
	Domain, Host       string
}

const PageSize = 50

// Pin the first page's high-water mark so that new requests do not cause
// duplicates or gaps while navigating a busy log.
func List(ctx context.Context, db *sql.DB, f Filter) ([]Row, bool, error) {
	var args []any
	var conditions []string
	add := func(expr string, v any) {
		args = append(args, v)
		conditions = append(conditions, fmt.Sprintf(expr, len(args)))
	}
	if f.ThroughID > 0 {
		add("id <= $%d", f.ThroughID)
	}
	if f.SiteID > 0 {
		add("site_id=$%d", f.SiteID)
	}
	if f.NodeID > 0 {
		add("node_id=$%d", f.NodeID)
	}
	for _, item := range []struct{ column, value string }{
		{"site_domain", f.Site}, {"username", f.Username}, {"auth_method", f.AuthMethod}, {"auth_result", f.AuthResult},
		{"request_method", f.Method}, {"session_ref", f.SessionRef},
	} {
		if item.value != "" {
			add(item.column+"=$%d", item.value)
		}
	}
	if f.Status != "" {
		if strings.HasSuffix(f.Status, "xx") {
			add("status_code / 100 = $%d::integer", int(f.Status[0]-'0'))
		} else {
			add("status_code = $%d::text::smallint", f.Status)
		}
	}
	if f.IP != "" {
		add("source_ip <<= $%d::inet", f.IP)
	}
	if f.Path != "" {
		add("strpos(request_path,$%d)>0", f.Path)
	}
	if f.Query != "" {
		add("strpos(request_query,$%d)>0", f.Query)
	}
	if !f.From.IsZero() {
		add("occurred_at >= $%d", f.From)
	}
	if !f.Until.IsZero() {
		add("occurred_at < $%d", f.Until)
	}
	query := `SELECT id,occurred_at,site_id,site_domain,node_id,COALESCE(host(source_ip),''),host,
		request_method,request_path,request_query,protocol,status_code,request_bytes,response_bytes,duration_us,
		auth_method,auth_result,reason,username,COALESCE(password_id,0),password_name,COALESCE(session_ref,''),user_agent,referer,details FROM access_logs`
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT %d OFFSET $%d", PageSize+1, len(args)+1)
	args = append(args, (f.Page-1)*PageSize)
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var result []Row
	for rows.Next() {
		var r Row
		var detail []byte
		if err := rows.Scan(&r.ID, &r.Started, &r.SiteID, &r.Domain, &r.NodeID, &r.IP, &r.Host,
			&r.Method, &r.Path, &r.Query, &r.Protocol, &r.Status, &r.RequestBytes, &r.ResponseBytes, &r.DurationUS,
			&r.AuthMethod, &r.AuthResult, &r.Reason, &r.Username, &r.PasswordID, &r.PasswordName, &r.SessionRef, &r.UserAgent, &r.Referer, &detail); err != nil {
			return nil, false, err
		}
		if len(detail) > 0 {
			if err := json.Unmarshal(detail, &r.Details); err != nil {
				return nil, false, err
			}
		}
		result = append(result, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(result) > PageSize {
		return result[:PageSize], true, nil
	}
	return result, false, nil
}
