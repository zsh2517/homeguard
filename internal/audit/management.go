package audit

import (
	"context"
	"database/sql"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"homelab-gateway/internal/clientip"
)

type managementKey struct{}

type managementEvent struct {
	operation, source, actor, name, reason string
	remote                                 netip.Addr
	settings                               string
	actorID, targetID, siteID              int64
	recorded                               bool
}

func management(ctx context.Context) *managementEvent {
	event, _ := ctx.Value(managementKey{}).(*managementEvent)
	return event
}

func ManagementActor(r *http.Request, id int64, username string) {
	if e := management(r.Context()); e != nil {
		e.actorID, e.actor = id, username
	}
}

func ManagementTarget(r *http.Request, id, siteID int64, name string) {
	if e := management(r.Context()); e != nil {
		e.targetID, e.siteID, e.name = id, siteID, name
	}
}

func ManagementFailed(r *http.Request, reason string) {
	if e := management(r.Context()); e != nil {
		e.reason = reason
	}
}

// Callers build this summary from an explicit list of non-secret settings.
func ManagementSettings(ctx context.Context, summary string) {
	if e := management(ctx); e != nil {
		e.settings = summary
	}
}

func BootstrapContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, managementKey{}, &managementEvent{operation: "user.bootstrap", source: "cli", actor: "CLI"})
}

type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (e *managementEvent) insert(ctx context.Context, db execer, result string) error {
	// Copy display labels into the event while the target still has this name.
	// The object IDs remain meaningful after a rename, soft delete or name reuse.
	_, err := db.ExecContext(ctx, `INSERT INTO audit_events
		(kind,result,method,operation,actor_id,username,target_id,target_name,site_id,site_domain,source_ip,reason,settings_summary)
		VALUES ('management',$1,$2,$3,NULLIF($4::bigint,0),$5,NULLIF($6::bigint,0),
		    COALESCE(NULLIF($7,''), CASE WHEN $3 LIKE 'password.%' OR $3 IN ('audit.reveal','audit.copy')
		        THEN (SELECT name FROM site_passwords WHERE id=$6 AND
		          (site_id=$8 OR (site_group_id IS NOT NULL AND $3 IN ('audit.reveal','audit.copy')))) END,''),
		    NULLIF($8::bigint,0),COALESCE((SELECT domain FROM sites WHERE id=$8),''),$9,$10,
		    CASE WHEN $1='success' THEN $11 ELSE '' END)`,
		result, e.source, e.operation, e.actorID, e.actor, e.targetID, e.name, e.siteID, sourceIP(e.remote), e.reason, e.settings)
	return err
}

// Successful configuration writes and their audit rows share a transaction.
func CommitManagement(ctx context.Context, tx *sql.Tx, targetID, siteID int64, name string) error {
	e := management(ctx)
	if e == nil {
		return tx.Commit()
	}
	e.targetID, e.siteID, e.name = targetID, siteID, name
	if err := e.insert(ctx, tx, "success"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	e.recorded = true
	return nil
}

// A reveal response is audited before any secret is sent to the client.
// Capture statuses without buffering response contents or storing form values.
type managementResponse struct {
	http.ResponseWriter
	db            *sql.DB
	request       *http.Request
	event         *managementEvent
	sent, blocked bool
}

func (w *managementResponse) FlushError() error {
	if !w.sent {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *managementResponse) WriteHeader(status int) {
	if w.sent {
		return
	}
	w.sent = true
	e := w.event
	action := w.request.PostForm.Get("credential_action")
	if e.operation == "invitation.reveal" && action == "copy_link" {
		e.operation = "invitation.copy_link"
	} else if (e.operation == "password.reveal" || e.operation == "site_group_password.reveal" || e.operation == "audit.reveal" || e.operation == "site.identity_key.reveal" || e.operation == "node.reveal" || e.operation == "invitation.reveal") && action == "copy" {
		e.operation = strings.TrimSuffix(e.operation, "reveal") + "copy"
	}
	if !e.recorded && w.db != nil {
		if e.reason == "" && status >= 400 {
			e.reason = "http_" + strconv.Itoa(status)
		}
		result := "success"
		if e.reason != "" {
			result = "failure"
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(w.request.Context()), 3*time.Second)
		err := e.insert(ctx, w.db, result)
		cancel()
		if err != nil {
			log.Printf("management audit write failed (operation %s, database error %T)", e.operation, err)
			if result == "success" {
				w.blocked = true
				w.Header().Del("Location")
				http.Error(w.ResponseWriter, "无法记录管理操作，请重试。", http.StatusServiceUnavailable)
				return
			}
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *managementResponse) Write(p []byte) (int, error) {
	if !w.sent {
		w.WriteHeader(http.StatusOK)
	}
	if w.blocked {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}

func Manage(db *sql.DB, source, operation string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := objectID(r.PathValue("id"))
		e := &managementEvent{operation: operation, source: source, remote: clientip.FromRequest(r)}
		switch {
		case strings.HasPrefix(operation, "user."), strings.HasPrefix(operation, "node."),
			strings.HasPrefix(operation, "user_group."), strings.HasPrefix(operation, "site_group."):
			e.targetID = id
		case strings.HasPrefix(operation, "site_group_password."):
			e.targetID = objectID(r.PathValue("password"))
		case strings.HasPrefix(operation, "site."):
			e.siteID, e.targetID = id, id
		case strings.HasPrefix(operation, "password."):
			e.siteID = id
			e.targetID = objectID(r.PathValue("password"))
		}
		r = r.WithContext(context.WithValue(r.Context(), managementKey{}, e))
		out := &managementResponse{ResponseWriter: w, db: db, request: r, event: e}
		next(out, r)
		if !out.sent {
			out.WriteHeader(http.StatusOK)
		}
	}
}

func objectID(raw string) int64 {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}
