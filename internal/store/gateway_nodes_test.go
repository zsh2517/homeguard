package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"homelab-gateway/internal/accesslog"
)

func TestGatewayNodeAuthorizationAndAssignments(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires isolated node database with no active gateways")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := Store{DB: db}
	ctx := context.Background()
	tag := fmt.Sprintf("node-%d", time.Now().UnixNano())
	var previousName string
	var previousHash []byte
	if err = db.QueryRowContext(ctx, "SELECT name,token_hash FROM gateway_nodes WHERE id=1").Scan(&previousName, &previousHash); err != nil {
		t.Fatal("migration did not reserve node 1", err)
	}
	defer func() {
		if _, err := db.ExecContext(ctx, "UPDATE gateway_nodes SET name=$1,token_hash=$2 WHERE id=1", previousName, previousHash); err != nil {
			t.Error(err)
		}
	}()
	if err = s.RenameNode(ctx, 1, tag); err != nil {
		t.Fatal(err)
	}
	if err = s.EnsureSelfNode(ctx, tag+"-SELF"); err != nil {
		t.Fatal(err)
	}
	reserved, err := s.NodeByToken(ctx, tag+"-SELF")
	if err != nil || reserved.ID != 1 || reserved.Name != tag {
		t.Fatalf("reserved node identity changed: %+v, %v", reserved, err)
	}
	list, err := s.GatewayNodes(ctx)
	if err != nil || len(list) == 0 || list[0].ID != 1 {
		t.Fatal("reserved node is missing from first row", err)
	}
	// Once the reserved node is renamed, a regular node may be called SELF.
	edge, token, err := s.CreateNode(ctx, "SELF")
	if err != nil || edge.ID <= 1 || token == "" {
		t.Fatal("could not create remote node", err)
	}
	defer func() {
		_, _ = db.ExecContext(ctx, "UPDATE gateway_nodes SET deleted_at=now() WHERE id=$1 AND deleted_at IS NULL", edge.ID)
	}()
	if _, err = s.NodeByToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.RevealNodeToken(ctx, 1); !errors.Is(err, ErrReservedNodeToken) {
		t.Fatal("reserved token can be revealed")
	}
	if _, _, err = s.RotateNodeToken(ctx, 1); !errors.Is(err, ErrReservedNodeToken) {
		t.Fatal("reserved token can be rotated")
	}
	if _, plain, err := s.RevealNodeToken(ctx, edge.ID); err != nil || plain != token {
		t.Fatal("ordinary token reveal failed", err)
	}
	if err = s.EnsureSelfNode(ctx, token); err == nil {
		t.Fatal("accepted another node's token for the reserved node")
	}
	if err = s.EnsureSelfNode(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = s.NodeByToken(ctx, tag+"-SELF"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("previous reserved token still works: %v", err)
	}
	if _, err = s.NodeByToken(ctx, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("empty credential accepted")
	}
	if err = s.DeleteNode(ctx, 1); !errors.Is(err, ErrBadInput) {
		t.Fatal("deleted renamed reserved node")
	}
	if err = s.TouchNode(ctx, edge.ID); err != nil {
		t.Fatal(err)
	}
	if fresh, err := s.NodeByToken(ctx, token); err != nil || fresh.LastSeen == nil {
		t.Fatal("missing node heartbeat", err)
	}

	site := Site{Name: tag, PublicURL: "http://" + tag + ".test", Aliases: []string{"http://alias-" + tag + ".test:8123"}, UpstreamURL: "http://192.168.1.1:8080", Enabled: true, Policy: "public"}
	if err = site.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	site, err = s.SaveSite(ctx, site)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteSite(ctx, site.ID)
	if !slices.Equal(site.NodeIDs, []int64{1}) {
		t.Fatal("default assignment missing", site.NodeIDs)
	}
	alias := "alias-" + tag + ".test"
	assertRoute := func(id int64, host string, want bool) {
		t.Helper()
		v, err := s.NodeSiteByDomain(ctx, id, host)
		if want && (err != nil || v.ID != site.ID || v.Domain != host) || !want && !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("route %d %s expected %v, got id=%d error=%v", id, host, want, v.ID, err)
		}
	}
	assertRoute(1, alias, true)
	assertRoute(edge.ID, alias, false)
	site.NodeIDs = []int64{edge.ID}
	site, err = s.SaveSite(ctx, site)
	if err != nil {
		t.Fatal(err)
	}
	assertRoute(1, alias, false)
	assertRoute(edge.ID, alias, true)
	// A stale worker can only append to an assigned, enabled route. A
	// detailed batch sent to a basic site loses its extra columns.
	entries := []accesslog.Entry{{Started: time.Now(), Status: 200, Path: "/one", Details: &accesslog.Details{Upstream: "ignored"}},
		{Started: time.Now(), Status: 204, Path: "/two", Query: "token=hidden"}}
	appendLogs := func(nodeID int64, host string) {
		t.Helper()
		if err := s.AppendRequestLogs(ctx, nodeID, site.ID, host, host+":8123", entries); err != nil {
			t.Fatal(err)
		}
	}
	appendLogs(1, alias)
	appendLogs(edge.ID, "wrong.test")
	appendLogs(edge.ID, alias)
	checkLogs := func() {
		t.Helper()
		rows, _, err := accesslog.List(ctx, db, accesslog.Filter{SiteID: site.ID, Page: 1})
		if err != nil || len(rows) != 2 {
			t.Fatal("unexpected logged requests", len(rows), err)
		}
		for _, row := range rows {
			if row.NodeID != edge.ID || row.Domain != alias || row.Details != nil || (row.Path == "/two" && row.Query != "token=[redacted]") {
				t.Fatal("gateway assignment, masking or log level not enforced")
			}
		}
	}
	checkLogs()
	site.NodeIDs = nil
	site, err = s.SaveSite(ctx, site)
	if err != nil || !slices.Equal(site.NodeIDs, []int64{edge.ID}) {
		t.Fatal("legacy edits overwrote existing routing", err)
	}
	_, renewed, err := s.RotateNodeToken(ctx, edge.ID)
	if err != nil || renewed == token {
		t.Fatal("could not rotate ordinary token", err)
	}
	if _, err = s.NodeByToken(ctx, token); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("old node token still accepted")
	}
	if _, plain, err := s.RevealNodeToken(ctx, edge.ID); err != nil || plain != renewed {
		t.Fatal("rotated token reveal failed", err)
	}
	token = renewed
	remote, err := s.NodeSites(ctx, edge.ID)
	if err != nil || len(remote) != 1 || remote[0].ID != site.ID || !slices.Equal(site.Aliases, remote[0].Aliases) {
		t.Fatal("incorrect node snapshot", err)
	}
	site.NodeIDs = []int64{1, -1}
	if _, err = s.SaveSite(ctx, site); !errors.Is(err, ErrBadInput) {
		t.Fatal("invalid assignment accepted")
	}
	assertRoute(1, site.Domain, false)
	assertRoute(edge.ID, site.Domain, true)
	if err = s.DeleteNode(ctx, edge.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.NodeByToken(ctx, token); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("deleted node authenticated")
	}
	if err = s.TouchNode(ctx, edge.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("deleted node refreshed its heartbeat")
	}
	assertRoute(edge.ID, alias, false)
	assertRoute(1, alias, false)
	appendLogs(edge.ID, alias)
	checkLogs()
}
