package accesslog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"homelab-gateway/internal/logquery"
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
	PathMode                                                                            string
	Selection                                                                           logquery.Selection
	From, Until                                                                         time.Time
	SiteID, NodeID, ThroughID, BeforeID, AfterID                                        int64
	Page, PageSize                                                                      int
}

type Row struct {
	Entry
	ID, SiteID, NodeID int64
	Domain, Host       string
}

const PageSize = logquery.DefaultPageSize

// Pin the first page's high-water mark so that new requests do not cause
// duplicates or gaps while navigating a busy log.
func (f Filter) query() logquery.Query {
	q := logquery.Access(f.Selection, f.Site, f.Username, f.SiteID, f.NodeID)
	if f.ThroughID > 0 {
		q.Add("id <= $%d", f.ThroughID)
	}
	for _, item := range []struct{ column, value string }{
		{"auth_method", f.AuthMethod}, {"auth_result", f.AuthResult},
		{"request_method", f.Method}, {"session_ref", f.SessionRef},
	} {
		if item.value != "" {
			q.Add(item.column+"=$%d", item.value)
		}
	}
	if f.Status != "" {
		if strings.HasSuffix(f.Status, "xx") {
			q.Add("status_code / 100 = $%d::integer", int(f.Status[0]-'0'))
		} else {
			q.Add("status_code = $%d::text::smallint", f.Status)
		}
	}
	if f.IP != "" {
		q.Add("source_ip <<= $%d::inet", f.IP)
	}
	q.Path(f.PathMode, f.Path)
	if f.Query != "" {
		q.Add("strpos(request_query,$%d)>0", f.Query)
	}
	if !f.From.IsZero() {
		q.Add("occurred_at >= $%d", f.From)
	}
	if !f.Until.IsZero() {
		q.Add("occurred_at < $%d", f.Until)
	}
	return q
}

func Count(ctx context.Context, db *sql.DB, f Filter) (int64, error) {
	return f.query().Count(ctx, db)
}

func List(ctx context.Context, db *sql.DB, f Filter) ([]Row, bool, error) {
	const columns = `id,occurred_at,site_id,site_domain,node_id,COALESCE(host(source_ip),''),host,
		request_method,request_path,request_query,protocol,status_code,request_bytes,response_bytes,duration_us,
		auth_method,auth_result,reason,username,COALESCE(password_id,0),password_name,COALESCE(session_ref,''),user_agent,referer,details`
	page := logquery.Page{Number: f.Page, Size: f.PageSize, BeforeID: f.BeforeID, AfterID: f.AfterID}
	return logquery.List(ctx, db, f.query(), columns, page, func(rows *sql.Rows) (Row, error) {
		var r Row
		var detail []byte
		if err := rows.Scan(&r.ID, &r.Started, &r.SiteID, &r.Domain, &r.NodeID, &r.IP, &r.Host,
			&r.Method, &r.Path, &r.Query, &r.Protocol, &r.Status, &r.RequestBytes, &r.ResponseBytes, &r.DurationUS,
			&r.AuthMethod, &r.AuthResult, &r.Reason, &r.Username, &r.PasswordID, &r.PasswordName, &r.SessionRef, &r.UserAgent, &r.Referer, &detail); err != nil {
			return Row{}, err
		}
		if len(detail) > 0 {
			if err := json.Unmarshal(detail, &r.Details); err != nil {
				return Row{}, err
			}
		}
		return r, nil
	})
}
