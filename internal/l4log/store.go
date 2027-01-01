package l4log

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"homelab-gateway/internal/logquery"
)

// The RPC transport authenticates nodeID separately. Never accept a node
// identity or a separately supplied source IP from the submitted entries.
func Append(ctx context.Context, db *sql.DB, nodeID int64, entries []Entry) error {
	if nodeID <= 0 {
		return errors.New("invalid L4 log node")
	}
	raw, err := batchJSON(entries)
	if err != nil {
		return err
	}
	// Only a live node can append. A replay after a lost acknowledgement
	// cannot overwrite an earlier event, even with different contents.
	_, err = db.ExecContext(ctx, `INSERT INTO l4_logs(
        occurred_at,started_at,node_id,connection_id,seq,event,stage,protocol,result,reason,
        listener,peer,source,source_ip,sni,offered_alpn,alpn,rule,upstream,closed_by,
        upload_bytes,download_bytes,duration_us)
        SELECT r."at",r.started,g.id,r.connection_id,r.seq,r.event,r.stage,r.protocol,r.result,r.reason,
            r.listener,r.peer,r.source,r.source_ip,r.sni,COALESCE(r.offered_alpn,'{}'),r.alpn,r.rule,r.upstream,
            r.closed_by,r.upload_bytes,r.download_bytes,r.duration_us
        FROM gateway_nodes g CROSS JOIN jsonb_to_recordset($2::jsonb) AS r(
            "at" timestamptz,started timestamptz,connection_id uuid,seq integer,event text,stage text,
            protocol text,result text,reason text,listener text,peer text,source text,source_ip inet,sni text,
            offered_alpn text[],alpn text,rule text,upstream text,closed_by text,upload_bytes bigint,download_bytes bigint,duration_us bigint)
        WHERE g.id=$1 AND g.deleted_at IS NULL
        ON CONFLICT (connection_id,node_id,seq) DO NOTHING`, nodeID, raw)
	return err
}

func batchJSON(entries []Entry) ([]byte, error) {
	if len(entries) == 0 || len(entries) > BatchLimit {
		return nil, errors.New("invalid L4 log batch size")
	}
	type record struct {
		Entry
		SourceIP string `json:"source_ip"`
	}
	rows := make([]record, len(entries))
	for i, e := range entries {
		if err := e.Validate(); err != nil {
			return nil, fmt.Errorf("invalid L4 event %d: %w", i, err)
		}
		src, err := netip.ParseAddrPort(e.Source)
		if err != nil {
			return nil, errors.New("invalid L4 source address")
		}
		// PostgreSQL inet has no scope IDs. Preserve the full original
		// endpoint for display, and normalize only the indexed host value.
		rows[i] = record{e, src.Addr().Unmap().WithZone("").String()}
	}
	return json.Marshal(rows)
}

type Filter struct {
	ConnectionID, Event, IP, Listener, ClosedBy, Protocol, Result, SNI, Upstream string
	NodeID, ThroughID, BeforeID, AfterID                                         int64
	Page, PageSize                                                               int
	From, Until                                                                  time.Time
}

type Row struct {
	Entry
	ID, NodeID int64
	NodeName   string
}

func (f Filter) query() logquery.Query {
	q := logquery.L4(f.NodeID)
	if f.ThroughID > 0 {
		q.Add("id <= $%d", f.ThroughID)
	}
	if f.ConnectionID != "" {
		q.Add("connection_id=$%d::uuid", f.ConnectionID)
	}
	if f.IP != "" {
		q.Add("source_ip <<= $%d::inet", f.IP)
	}
	for _, p := range []struct{ column, value string }{
		{"event", f.Event}, {"closed_by", f.ClosedBy}, {"result", f.Result},
	} {
		if p.value != "" {
			q.Add(p.column+"=$%d", p.value)
		}
	}
	for _, p := range []struct{ column, value string }{
		{"listener", f.Listener}, {"protocol", f.Protocol}, {"sni", f.SNI}, {"upstream", f.Upstream},
	} {
		if p.value != "" {
			q.Add("strpos(lower("+p.column+"),lower($%d))>0", p.value)
		}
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
	const columns = `id,node_id,COALESCE((SELECT name FROM gateway_nodes WHERE id=l4_logs.node_id),''),
        occurred_at,started_at,connection_id::text,seq,event,stage,protocol,result,reason,
        listener,peer,source,sni,to_json(offered_alpn),alpn,rule,upstream,closed_by,
        upload_bytes,download_bytes,duration_us`
	page := logquery.Page{Number: f.Page, Size: f.PageSize, BeforeID: f.BeforeID, AfterID: f.AfterID}
	return logquery.List(ctx, db, f.query(), columns, page, func(rows *sql.Rows) (Row, error) {
		var r Row
		var offered []byte
		if err := rows.Scan(&r.ID, &r.NodeID, &r.NodeName, &r.At, &r.Started, &r.ConnectionID, &r.Seq,
			&r.Event, &r.Stage, &r.Protocol, &r.Result, &r.Reason, &r.Listener, &r.Peer, &r.Source, &r.SNI,
			&offered, &r.ALPN, &r.Rule, &r.Upstream, &r.ClosedBy, &r.UploadBytes, &r.DownloadBytes, &r.DurationUS); err != nil {
			return Row{}, err
		}
		if err := json.Unmarshal(offered, &r.OfferedALPN); err != nil {
			return Row{}, err
		}
		return r, nil
	})
}
