package store_test

import (
	"context"
	"database/sql"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"homelab-gateway/internal/l4log"
	"homelab-gateway/internal/store"
)

func TestL4LogStorage(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires isolated PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("pgx", dsn)
	check(err)
	defer db.Close()
	s := store.Store{DB: db}
	id := uuid.NewString()
	node, _, err := s.CreateNode(ctx, "log-"+id)
	check(err)
	started := time.Now().UTC().Truncate(time.Microsecond)
	first := l4log.Entry{
		At: started, Started: started, ConnectionID: id, Seq: 1,
		Event: "connect", Stage: "tcp", Result: "empty",
		Peer: "127.0.0.1:4111", Source: "[2001:db8::f]:31234", Listener: "[::]:9090",
	}
	fallback := first
	fallback.Seq = 2
	fallback.At = started.Add(time.Millisecond)
	fallback.Event = "fallback"
	fallback.Upstream = "Greeting.Test:2525"
	fallback.Reason = "empty_timeout"
	last := fallback
	last.Seq = 3
	last.At = started.Add(2 * time.Second)
	last.Event = "close"
	last.Result = "closed"
	last.ClosedBy = "upstream"
	last.DurationUS = 2000000
	last.UploadBytes = 64
	last.DownloadBytes = 1024

	count := func(f l4log.Filter, want int64) {
		t.Helper()
		n, err := l4log.Count(ctx, db, f)
		check(err)
		if n != want {
			t.Fatalf("filter %+v: got %d rows, want %d", f, n, want)
		}
	}
	all := l4log.Filter{ConnectionID: id, NodeID: node.ID}
	bad := last
	bad.ClosedBy = "invalid"
	if err := l4log.Append(ctx, db, node.ID, []l4log.Entry{first, bad}); err == nil {
		t.Fatal("invalid close event accepted")
	}
	count(all, 0)
	check(l4log.Append(ctx, db, node.ID, []l4log.Entry{first}))
	count(all, 1) // The connection is still open.
	check(l4log.Append(ctx, db, node.ID, []l4log.Entry{first, fallback, last}))
	replay := last
	replay.DownloadBytes = 1
	check(l4log.Append(ctx, db, node.ID, []l4log.Entry{replay}))
	count(all, 3)
	check(l4log.Append(ctx, db, store.SelfNodeID, []l4log.Entry{first}))
	count(l4log.Filter{ConnectionID: strings.ToUpper(id)}, 4)
	count(l4log.Filter{ConnectionID: id, IP: "2001:db8::/32"}, 4)
	count(l4log.Filter{ConnectionID: id, IP: "127.0.0.1"}, 0)
	count(l4log.Filter{ConnectionID: id, From: fallback.At, Until: last.At, Listener: ":9090", Result: "empty", Upstream: "greeting", Event: "fallback"}, 1)
	count(l4log.Filter{ConnectionID: id, ClosedBy: "client"}, 0)
	rows, more, err := l4log.List(ctx, db, all)
	check(err)
	if more || len(rows) != 3 || rows[0].Seq != 3 || rows[1].Seq != 2 || rows[2].Seq != 1 ||
		rows[0].NodeName != node.Name || rows[0].Source != first.Source || rows[0].Peer != first.Peer ||
		rows[0].ClosedBy != "upstream" || !rows[0].At.Equal(last.At) || !rows[0].Started.Equal(started) ||
		rows[0].UploadRate() != 32 || rows[0].DownloadRate() != 512 {
		t.Fatalf("round trip failed: %+v", rows)
	}

	// Use unique connections on one node to exercise page boundaries while
	// another batch arrives. SQL wildcard characters must be literal.
	batch := make([]l4log.Entry, 21)
	for i := range batch {
		e := first
		e.ConnectionID = uuid.NewString()
		e.Stage = "tls"
		e.Protocol = "Example_%"
		e.SNI = "edge.example.test"
		e.OfferedALPN = []string{"h2", "mqtt"}
		e.Rule = "TLS #2"
		batch[i] = e
	}
	check(l4log.Append(ctx, db, node.ID, batch))
	f := l4log.Filter{NodeID: node.ID, Protocol: "EXAMPLE_%", SNI: "EDGE.", PageSize: 20}
	count(f, 21)
	rows, more, err = l4log.List(ctx, db, f)
	check(err)
	if !more || len(rows) != 20 || !slices.Equal(rows[0].OfferedALPN, batch[0].OfferedALPN) || rows[0].Rule != "TLS #2" {
		t.Fatalf("first page: %+v, more %t", rows, more)
	}
	f.ThroughID = rows[0].ID
	f.BeforeID = rows[19].ID
	next := batch[0]
	next.ConnectionID = uuid.NewString()
	check(l4log.Append(ctx, db, node.ID, []l4log.Entry{next}))
	count(f, 21)
	rows, more, err = l4log.List(ctx, db, f)
	check(err)
	if more || len(rows) != 1 || rows[0].ID >= f.BeforeID {
		t.Fatal("unstable page boundary")
	}
	f.BeforeID = 0
	f.AfterID = rows[0].ID
	rows, more, err = l4log.List(ctx, db, f)
	check(err)
	if more || len(rows) != 20 || rows[0].ID != f.ThroughID {
		t.Fatal("newer records crossed the frozen boundary")
	}
	count(l4log.Filter{NodeID: node.ID, Protocol: "_%"}, 22)

	check(s.DeleteNode(ctx, node.ID))
	first.Seq = 4
	check(l4log.Append(ctx, db, node.ID, []l4log.Entry{first}))
	count(all, 3)
}
