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
)

func TestResolvePrivateAccess(t *testing.T) {
	for _, private := range []Site{
		{Policy: "allowlist", UserAuth: true},
		{Policy: "allowlist", PasswordAuth: true},
		{Policy: "authenticated", UserAuth: true, PasswordAuth: true},
		{Policy: "authenticated", PasswordAuth: true},
	} {
		public := Site{ID: 1, Policy: "public"}
		off := false
		public.resolveAccess(private, &off, &off)
		if public.UserAuth || public.PasswordAuth {
			t.Fatal("public site activated a saved login method")
		}
		again := Site{ID: 1, Policy: "public"}
		again.resolveAccess(public, nil, nil)
		policy, user, password := again.PrivateAccess()
		if policy != private.Policy || user != private.UserAuth || password != private.PasswordAuth {
			t.Errorf("saved policy %s, user=%t, password=%t", policy, user, password)
		}
		restricted := Site{ID: 1, Policy: policy}
		restricted.resolveAccess(again, nil, nil)
		if restricted.UserAuth != user || restricted.PasswordAuth != password || restricted.private != (privateAccess{}) {
			t.Fatal("omitted API flags did not restore the private options")
		}
	}
}

func TestPathAllowlistStorage(t *testing.T) {
	s, ctx, tag, empty := groupFixture(t)
	if empty.PathAllowlist != "" {
		t.Fatal("new site unexpectedly has public paths")
	}
	const rules = "^/api/member/pricing$\n^/assets/"
	alias := "alias-" + tag + ".test"
	v := Site{Name: tag + "-paths", PublicURL: "https://paths-" + tag + ".test",
		Aliases: []string{"https://" + alias}, UpstreamURL: "http://localhost",
		Enabled: true, Policy: "allowlist", UserAuth: true, PathAllowlist: "^/api/member/pricing$\r\n\r\n^/assets/\r\n"}
	if err := v.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	saved, err := s.SaveSite(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteSite(ctx, saved.ID)
	edit, err := s.SiteForEdit(ctx, saved.ID)
	if err != nil || edit.PathAllowlist != rules || !edit.PathAllowlistSet {
		t.Fatal("missing normalized rules in editor", err)
	}
	route, err := s.NodeSiteByDomain(ctx, SelfNodeID, alias)
	if err != nil || route.PathAllowlist != rules || route.Policy != "allowlist" {
		t.Fatal("alias lost rules or its private policy", err)
	}
	legacy := edit
	legacy.PathAllowlist, legacy.PathAllowlistSet = "", false
	saved, err = s.SaveSiteAPI(ctx, legacy, nil, nil)
	if err != nil || saved.PathAllowlist != rules {
		t.Fatal("omitted field reset public paths", err)
	}
	bad := edit
	bad.PathAllowlist = "^/valid$\n["
	if _, err := s.SaveSite(ctx, bad); !errors.Is(err, ErrBadInput) {
		t.Fatal("invalid rules accepted by store", err)
	}
	snapshot := func(want string) {
		t.Helper()
		sites, err := s.NodeSites(ctx, SelfNodeID)
		if err != nil || !slices.ContainsFunc(sites, func(site Site) bool {
			return site.ID == edit.ID && site.PathAllowlist == want
		}) {
			t.Fatal("node received wrong public paths", err)
		}
	}
	snapshot(rules)
	copied := Site{Name: tag + "-copy", PublicURL: "https://copy-" + tag + ".test",
		Copy: &SiteCopy{SourceID: edit.ID, Access: true}, UpstreamURL: v.UpstreamURL, Policy: v.Policy, UserAuth: true}
	if err := copied.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	copied, err = s.SaveSite(ctx, copied)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteSite(ctx, copied.ID)
	if copied.PathAllowlist != "" {
		t.Fatal("access copy inherited public paths")
	}
	edit.PathAllowlist = "^/health$"
	if _, err := s.SaveSite(ctx, edit); err != nil {
		t.Fatal(err)
	}
	snapshot(edit.PathAllowlist)
	edit.PathAllowlist = ""
	if _, err := s.SaveSiteAPI(ctx, edit, nil, nil); err != nil {
		t.Fatal(err)
	}
	snapshot("")
}

func TestSiteCachePolicyStorage(t *testing.T) {
	s, ctx, tag, site := groupFixture(t)
	if site.CachePolicy == nil || site.CachePolicy.Mode != "no_store" || len(site.CachePolicy.Rules) != 0 {
		t.Fatal("new site did not default to no_store")
	}
	alias := "alias-" + tag + ".test"
	site.Aliases = []string{"https://" + alias}
	site.CachePolicy = &CachePolicy{Mode: "media", Rules: []CacheRule{
		{Pattern: "^/preview/member/", Mode: "no_store"},
		{Pattern: "^/preview/", Mode: "custom", MaxAge: 120, MustRevalidate: true},
	}}
	if _, err := s.SaveSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	check := func(got Site, err error) {
		t.Helper()
		if err != nil || got.CachePolicy == nil || got.CachePolicy.Mode != site.CachePolicy.Mode ||
			!slices.EqualFunc(got.CachePolicy.Rules, site.CachePolicy.Rules, func(a, b CacheRule) bool {
				a.compiled, b.compiled = nil, nil
				return a == b
			}) {
			t.Fatalf("cache policy not preserved: %+v, %v", got.CachePolicy, err)
		}
	}
	check(s.SiteForEdit(ctx, site.ID))
	check(s.NodeSiteByDomain(ctx, SelfNodeID, alias))
	legacy := site
	legacy.CachePolicy = nil
	if err := legacy.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSiteAPI(ctx, legacy, nil, nil); err != nil {
		t.Fatal(err)
	}
	bad := site
	bad.CachePolicy = &CachePolicy{Mode: "static", Rules: []CacheRule{{Pattern: "[", Mode: "force"}}}
	if _, err := s.SaveSite(ctx, bad); !errors.Is(err, ErrBadInput) {
		t.Fatalf("invalid cache rule accepted: %v", err)
	}
	snapshot, err := s.NodeSites(ctx, SelfNodeID)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(snapshot, func(v Site) bool { return v.ID == site.ID })
	if i < 0 {
		t.Fatal("site missing from snapshot")
	}
	check(snapshot[i], nil)
	site.CachePolicy = &CachePolicy{Mode: "follow"}
	if _, err := s.SaveSiteAPI(ctx, site, nil, nil); err != nil {
		t.Fatal(err)
	}
	check(s.SiteByDomain(ctx, alias))
}

func TestPrivateAccessLifecycle(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set GATEWAY_STORE_TEST_DATABASE_URL to exercise migrated PostgreSQL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := Store{DB: db}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tag := fmt.Sprintf("private-%d", time.Now().UnixNano())
	hash, err := HashPassword(tag)
	if err != nil {
		t.Fatal(err)
	}
	member, err := s.SaveUser(ctx, User{Username: tag, Role: "user", Enabled: true}, hash)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if member.ID != 0 {
			if err := s.DeleteUser(ctx, member.ID); err != nil {
				t.Error(err)
			}
		}
	}()
	ids := []int64{member.ID}
	v := Site{Name: tag, PublicURL: "http://" + tag + ".test", UpstreamURL: "http://localhost",
		Enabled: true, Policy: "allowlist", UserAuth: true, PasswordAuth: true, AllowedUserIDs: ids}
	if err = v.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	save := func() {
		t.Helper()
		written, err := s.SaveSite(ctx, v)
		if err != nil {
			t.Fatal(err)
		}
		v, err = s.SiteForEdit(ctx, written.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	save()
	defer s.DeleteSite(ctx, v.ID)
	if _, err := s.CreateSitePassword(ctx, v.ID, "visitor", tag, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenPasswordSession(ctx, v.ID, tag, tag+"-pw"); err != nil {
		t.Fatal(err)
	}
	_, token, err := s.Login(ctx, tag, tag)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO site_sessions(id,site_id,control_id,expires_at)
		VALUES ($1,$2,$3,now()+interval '1 hour')`, tag, v.ID, sessionID(token)); err != nil {
		t.Fatal(err)
	}

	// The hidden list must survive authenticated mode, even when stale or empty
	// data is submitted. The saved scope also survives password-only mode.
	v.Policy, v.AllowedUserIDs = "authenticated", []int64{}
	save()
	v.Policy, v.UserAuth, v.AllowedUserIDs = "allowlist", false, nil
	save()
	if !slices.Equal(v.AllowedUserIDs, ids) || v.Policy != "authenticated" {
		t.Fatal("disabling accounts lost the selected users or scope")
	}
	if allowed, err := s.CanAccess(ctx, v.ID, member.ID); err != nil || allowed {
		t.Fatalf("saved grant authorized a disabled method: %v", err)
	}
	if _, _, _, err := s.CheckSiteSession(ctx, v.ID, tag); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("account session survived disabling account login: %v", err)
	}
	v.Policy = "public"
	save()
	v.AllowedUserIDs = []int64{}
	save()
	policy, user, password := v.PrivateAccess()
	if policy != "authenticated" || user || !password || !slices.Equal(v.AllowedUserIDs, ids) {
		t.Fatal("public edit overwrote private options")
	}
	route, err := s.NodeSiteByDomain(ctx, SelfNodeID, v.Domain)
	if err != nil || route.Policy != "public" || route.UserAuth || route.PasswordAuth || route.private != (privateAccess{}) {
		t.Fatalf("public route received inactive settings: %v", err)
	}
	if _, _, _, err := s.CheckSiteSession(ctx, v.ID, tag+"-pw"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("password session survived switching to public: %v", err)
	}
	if _, err := s.OpenPasswordSession(ctx, v.ID, tag, tag+"-public"); !errors.Is(err, ErrPasswordAuthOff) {
		t.Fatalf("inactive password opened a new session: %v", err)
	}
	v.Policy, v.AllowedUserIDs = policy, nil
	v, err = s.SaveSiteAPI(ctx, v, nil, nil)
	if err != nil || v.UserAuth || !v.PasswordAuth || !slices.Equal(v.AllowedUserIDs, ids) {
		t.Fatalf("legacy API restore lost settings: %v", err)
	}
	if _, err := s.OpenPasswordSession(ctx, v.ID, tag, tag+"-restored"); err != nil {
		t.Fatal(err)
	}
	v.UserAuth, v.Policy, v.AllowedUserIDs = true, "allowlist", nil
	save()
	if allowed, err := s.CanAccess(ctx, v.ID, member.ID); err != nil || !allowed {
		t.Fatalf("restored grant missing: %v", err)
	}
	var grantCount int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM site_grants WHERE site_id=$1", v.ID).Scan(&grantCount); err != nil || grantCount != 1 {
		t.Fatal("inactive grant was archived and recreated", err)
	}
	v.AllowedUserIDs = []int64{}
	save()
	v.Policy = "public"
	save()
	v.Policy, v.UserAuth, v.AllowedUserIDs = "allowlist", true, nil
	save()
	if len(v.AllowedUserIDs) != 0 {
		t.Fatal("restored an explicitly revoked grant")
	}
	v.AllowedUserIDs = ids
	save()
	v.Policy = "authenticated"
	save()
	if err := s.DeleteUser(ctx, member.ID); err != nil {
		t.Fatal(err)
	}
	member.ID = 0
	v.Policy, v.AllowedUserIDs = "allowlist", nil
	save()
	if len(v.AllowedUserIDs) != 0 {
		t.Fatal("deleted user survived in a saved list")
	}
}
