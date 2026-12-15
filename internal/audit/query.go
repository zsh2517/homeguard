package audit

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type Filter struct {
	SessionRef                                       string
	Operation, Target, App                           string
	Kind, Result, Method, Site, Username, IP, Reason string
	RequestMethod, RequestPath, RequestQuery         string
	From, Until                                      time.Time
	Page                                             int
	ThroughID                                        int64
}

type Row struct {
	SessionRef                                       string
	Operation, TargetName, Settings                  string
	ActorID, TargetID                                int64
	ID                                               int64
	Time                                             time.Time
	Kind, Result, Method, Site, Username, IP, Reason string
	RequestMethod, RequestPath, RequestQuery         string
	CanReveal                                        bool
}

const PageSize = 50

func LatestID(ctx context.Context, db *sql.DB) (int64, error) {
	var id int64
	err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id),0) FROM audit_events").Scan(&id)
	return id, err
}

func List(ctx context.Context, db *sql.DB, f Filter) ([]Row, bool, error) {
	var args []any
	var predicates []string
	add := func(expr string, value any) {
		args = append(args, value)
		predicates = append(predicates, fmt.Sprintf(expr, len(args)))
	}
	add("id <= $%d", f.ThroughID)
	if f.SessionRef != "" {
		add("session_ref = $%d", f.SessionRef)
	}
	for _, item := range []struct{ column, value string }{
		{"kind", f.Kind}, {"operation", f.Operation}, {"method", f.Method}, {"result", f.Result}, {"site_domain", f.Site}, {"username", f.Username}, {"reason", f.Reason}, {"request_method", f.RequestMethod},
	} {
		if item.value != "" {
			add(item.column+"=$%d", item.value)
		}
	}
	if f.RequestPath != "" {
		add("strpos(request_path, $%d) > 0", f.RequestPath)
	}
	if f.Target != "" {
		args = append(args, f.Target)
		n := len(args)
		predicates = append(predicates, fmt.Sprintf("(target_id::text=$%[1]d OR strpos(target_name,$%[1]d)>0)", n))
	}
	if f.App != "" {
		// Match the recorded name even after a rename. The stable client ID
		// still resolves through a soft-deleted application.
		add(`((kind='external_authorization' OR (kind='management' AND starts_with(operation,'external_app.')))
			AND (target_id::text=$%[1]d OR strpos(lower(target_name),lower($%[1]d))>0 OR
			target_id=(SELECT id FROM external_apps WHERE client_id=$%[1]d)))`, f.App)
	}
	if f.RequestQuery != "" {
		add("strpos(request_query, $%d) > 0", f.RequestQuery)
	}
	if f.IP != "" {
		add("source_ip <<= $%d::inet", f.IP)
	}
	if !f.From.IsZero() {
		add("occurred_at >= $%d", f.From)
	}
	if !f.Until.IsZero() {
		add("occurred_at < $%d", f.Until)
	}
	query := `SELECT id,occurred_at,kind,result,method,site_domain,username,COALESCE(host(source_ip),''),reason,
        password_id IS NOT NULL,request_method,request_path,request_query,operation,
        COALESCE(actor_id,0),COALESCE(target_id,0),target_name,settings_summary,COALESCE(session_ref,'') FROM audit_events`
	query += " WHERE " + strings.Join(predicates, " AND ")
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT %d OFFSET $%d", PageSize+1, len(args)+1)
	args = append(args, (f.Page-1)*PageSize)
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var entries []Row
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.ID, &r.Time, &r.Kind, &r.Result, &r.Method, &r.Site, &r.Username, &r.IP, &r.Reason, &r.CanReveal, &r.RequestMethod, &r.RequestPath, &r.RequestQuery, &r.Operation, &r.ActorID, &r.TargetID, &r.TargetName, &r.Settings, &r.SessionRef); err != nil {
			return nil, false, err
		}
		entries = append(entries, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(entries) > PageSize {
		return entries[:PageSize], true, nil
	}
	return entries, false, nil
}

// A failed attempt has no corresponding credential lookup, even by audit ID.
func RevealIDs(ctx context.Context, db *sql.DB, eventID int64) (siteID, passwordID int64, err error) {
	err = db.QueryRowContext(ctx, `SELECT site_id,password_id FROM audit_events WHERE id=$1 AND
        kind='site_password' AND result='success' AND method='password' AND password_id IS NOT NULL`, eventID).Scan(&siteID, &passwordID)
	return
}
