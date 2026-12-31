package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"
)

func TestNormalizeControlSite(t *testing.T) {
	v := Site{PublicURL: "https://Guard.Example.Test.:8443/", Aliases: []string{"http://Alias.test/"}, RequestLogMode: "basic"}
	if err := v.NormalizeControl(); err != nil || v.Domain != "guard.example.test" ||
		v.PublicURL != "https://guard.example.test:8443" || v.Aliases[0] != "http://alias.test" {
		t.Fatalf("incorrect control origins: %+v %v", v, err)
	}
	for _, invalid := range []Site{
		{PublicURL: "http://guard.test/login"},
		{PublicURL: v.PublicURL, Aliases: []string{"https://guard.example.test"}},
		{PublicURL: v.PublicURL, RequestLogMode: "invalid"},
	} {
		if invalid.NormalizeControl() == nil {
			t.Fatalf("accepted invalid control settings: %+v", invalid)
		}
	}
}

func TestControlSiteLifecycle(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires an isolated migrated database without an active controller")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	db, err := sql.Open("pgx", dsn)
	check(err)
	defer db.Close()
	s := Store{DB: db}
	var exists bool
	check(db.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM sites WHERE is_control)").Scan(&exists))
	if exists {
		t.Skip("requires a fresh database without a preconfigured control site")
	}
	tag := fmt.Sprintf("control-%d", time.Now().UnixNano())
	address := "https://" + tag + ".test"
	other := Site{Name: tag, PublicURL: "http://other." + tag + ".test", Aliases: []string{"https://taken." + tag + ".test"},
		UpstreamURL: "http://localhost", Enabled: true, Policy: "public"}
	check(other.Normalize(""))
	other, err = s.SaveSite(ctx, other)
	check(err)
	defer s.DeleteSite(ctx, other.ID)

	// A conflicting seed must not interrupt startup or take over an alias.
	tx, err := db.BeginTx(ctx, nil)
	check(err)
	defer tx.Rollback()
	var empty Site
	check(seedControlSite(ctx, tx, &empty, other.Aliases[0]))
	if empty.Domain != "" || empty.PublicURL != "" {
		t.Fatal("control site took over an existing alias")
	}
	check(tx.Rollback())
	applySwitch := func(want bool) {
		t.Helper()
		got, err := s.EnsureControlSite(ctx, address, want)
		check(err)
		if got != want {
			t.Fatalf("enabled=%t, want %t", got, want)
		}
	}
	applySwitch(false)
	sites, err := s.Sites(ctx)
	check(err)
	if len(sites) < 2 || !sites[0].IsControl || sites[0].Enabled || sites[0].PublicURL != address || sites[0].RequestLogMode != "basic" {
		t.Fatal("missing pinned, disabled control entry")
	}
	v := sites[0]
	if _, err := db.ExecContext(ctx, "UPDATE sites SET path_allowlist='^/public$' WHERE id=$1", v.ID); err == nil {
		t.Fatal("control site accepted path exceptions")
	}
	if _, err := db.ExecContext(ctx, `UPDATE sites SET cache_policy='{"mode":"follow"}' WHERE id=$1`, v.ID); err == nil {
		t.Fatal("control site accepted a proxy cache policy")
	}
	snapshot := func(enabled bool) {
		t.Helper()
		routes, err := s.NodeSites(ctx, SelfNodeID)
		check(err)
		if !slices.ContainsFunc(routes, func(r Site) bool {
			return r.ID == v.ID && r.IsControl && r.Domain == v.Domain && r.Enabled == enabled && slices.Equal(r.Aliases, v.Aliases)
		}) {
			t.Fatal("control domain not reserved in SELF snapshot")
		}
	}
	snapshot(false)
	if _, err := s.SaveControlSite(ctx, Site{ID: other.ID, PublicURL: address}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ordinary site converted to control: %v", err)
	}
	if _, err := s.SaveControlSite(ctx, Site{ID: v.ID, PublicURL: other.Aliases[0]}); err == nil {
		t.Fatal("overwrote another site's alias")
	}
	edit := Site{ID: v.ID, PublicURL: "https://guard." + tag + ".test", Aliases: []string{address}, RequestLogMode: "detailed",
		Enabled: true, Policy: "allowlist", UserAuth: true, PasswordAuth: true, IdentityHeaders: &IdentityHeaders{Enabled: true},
		SiteGroupID: 5, NodeIDs: []int64{4}, UpstreamURL: "http://other.test", PathAllowlist: "^/public$", CachePolicy: &CachePolicy{Mode: "media"}}
	v, err = s.SaveControlSite(ctx, edit)
	check(err)
	if v.Enabled || !v.IsControl || v.UserAuth || v.PasswordAuth || v.Policy != "public" || v.SiteGroupID != 0 ||
		v.UpstreamURL != "internal://control" || v.PathAllowlist != "" || v.CachePolicy != nil || v.IdentityHeaders.Enabled || !slices.Equal(v.NodeIDs, []int64{SelfNodeID}) {
		t.Fatal("editable fields escaped control site settings")
	}
	edit.IsControl = false
	if _, err = s.SaveSite(ctx, edit); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ordinary site update accepted a control ID: %v", err)
	}
	if err = s.DeleteSite(ctx, v.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("control deletion: %v", err)
	}
	if _, err = s.SaveSite(ctx, Site{Copy: &SiteCopy{SourceID: v.ID}}); !errors.Is(err, ErrBadInput) {
		t.Fatalf("control copy: %v", err)
	}
	if _, err = s.CreateSitePassword(ctx, v.ID, "test", "", nil); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("control password: %v", err)
	}
	if _, err = s.SaveSiteGroup(ctx, SiteGroup{Name: tag, SiteIDs: []int64{v.ID}, Policy: "public"}); !errors.Is(err, ErrBadInput) {
		t.Fatalf("control group assignment: %v", err)
	}
	applySwitch(true)
	defer s.EnsureControlSite(ctx, address, false)
	snapshot(true)
	route, err := s.SiteByDomain(ctx, tag+".test")
	check(err)
	if route.ID != v.ID || !route.IsControl || route.RequestLogMode != "detailed" {
		t.Fatal("control alias or logging mode lost on restart")
	}
	if _, err = s.SiteByID(ctx, v.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("controller became an OIDC client: %v", err)
	}
	if _, err = s.NodeSiteByDomain(ctx, SelfNodeID, v.Domain); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("controller accepted site authentication: %v", err)
	}

	repo, err := NewCertificateStore(ctx, db, []byte("0123456789abcdef0123456789abcdef"), true)
	check(err)
	id, err := repo.CreateCertificate(ctx, Certificate{Name: tag, Kind: "fixed", Method: "http-01", Domains: []string{v.Domain}},
		&SiteHTTPS{SiteID: v.ID, ForceHTTPS: true})
	check(err)
	defer repo.DeleteCertificate(ctx, id)
	defer repo.BindSite(ctx, SiteHTTPS{SiteID: v.ID})
	order, err := repo.ClaimOrder(ctx)
	check(err)
	if order.ID != id {
		t.Fatal("unexpected pending certificate")
	}
	chain, key, expiry := mockCertificate(t, order.Domains)
	check(repo.CompleteOrder(ctx, order, chain, key, expiry))
	certs, err := repo.NodeCertificates(ctx, SelfNodeID)
	check(err)
	if !slices.ContainsFunc(certs, func(c NodeCertificate) bool { return c.ID == id && slices.Equal(c.Hosts, []string{v.Domain}) }) {
		t.Fatal("control TLS material missing or assigned to an uncovered alias")
	}
	edge, _, err := s.CreateNode(ctx, tag)
	check(err)
	defer s.DeleteNode(ctx, edge.ID)
	// Simulate an invalid assignment from a stale writer.
	_, err = db.ExecContext(ctx, "INSERT INTO site_gateway_nodes(site_id,node_id) VALUES($1,$2)", v.ID, edge.ID)
	check(err)
	routes, err := s.NodeSites(ctx, edge.ID)
	check(err)
	certs, err = repo.NodeCertificates(ctx, edge.ID)
	check(err)
	if len(routes) != 0 || len(certs) != 0 {
		t.Fatal("remote gateway received a control route or key")
	}
	for _, host := range []string{"http://" + v.Domain, "https://uncovered.test"} {
		if _, err := s.SaveControlSite(ctx, Site{ID: v.ID, PublicURL: host}); !errors.Is(err, ErrBadInput) {
			t.Fatalf("origin change broke TLS binding: %s %v", host, err)
		}
	}
	applySwitch(false)
	snapshot(false)
	certs, err = repo.NodeCertificates(ctx, SelfNodeID)
	check(err)
	if slices.ContainsFunc(certs, func(c NodeCertificate) bool { return c.ID == id }) {
		t.Fatal("disabled control site still received a TLS key")
	}
}
