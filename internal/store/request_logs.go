package store

import (
	"context"
	"strings"

	"homelab-gateway/internal/accesslog"
)

// AppendRequestLogs validates the authenticated gateway's assignment, origin,
// enabled state and current logging level in the INSERT snapshot. Stale routes
// insert no rows. Neither a credential lookup nor a full site read is needed.
func (s *Store) AppendRequestLogs(ctx context.Context, nodeID, siteID int64, domain, host string, entries []accesslog.Entry) error {
	body, err := accesslog.BatchJSON(entries)
	if err != nil {
		return err
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	_, err = s.DB.ExecContext(ctx, `INSERT INTO access_logs(occurred_at,site_id,site_domain,node_id,source_ip,host,
		request_method,request_path,request_query,protocol,status_code,request_bytes,response_bytes,duration_us,
		auth_method,auth_result,reason,username,password_id,password_name,session_ref,user_agent,referer,details)
		SELECT (r->>'Started')::timestamptz,s.id,o.domain,$1,NULLIF(r->>'IP','')::inet,$4,
			r->>'Method',r->>'Path',r->>'Query',r->>'Protocol',(r->>'Status')::smallint,
			(r->>'RequestBytes')::bigint,(r->>'ResponseBytes')::bigint,(r->>'DurationUS')::bigint,
			r->>'AuthMethod',r->>'AuthResult',r->>'Reason',r->>'Username',NULLIF((r->>'PasswordID')::bigint,0),
			r->>'PasswordName',NULLIF(r->>'SessionRef',''),r->>'UserAgent',r->>'Referer',
			CASE WHEN s.request_log_mode='detailed' THEN r->'Details' END
		FROM site_origins o JOIN sites s ON s.id=o.site_id
		CROSS JOIN jsonb_array_elements($5::jsonb) r
		WHERE s.id=$2 AND o.domain=$3 AND o.deleted_at IS NULL AND s.deleted_at IS NULL
			AND s.enabled AND s.request_log_mode IN ('basic','detailed') AND `+nodeAssignment, nodeID, siteID, domain, host, body)
	return err
}
