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

func TestEffectiveSiteGroupAccess(t *testing.T) {
	local := Site{Policy: "allowlist", PasswordAuth: true}
	for _, tc := range []struct {
		group          SiteGroup
		policy         string
		user, password bool
	}{
		{SiteGroup{}, "allowlist", false, true},
		{SiteGroup{ID: 1, Policy: "allowlist", UserAuth: true}, "allowlist", true, true},
		{SiteGroup{ID: 1, Policy: "authenticated", UserAuth: true}, "authenticated", true, true},
		{SiteGroup{ID: 1, Policy: "authenticated", PasswordAuth: true}, "allowlist", false, true},
		{SiteGroup{ID: 1, Policy: "public"}, "public", false, false},
	} {
		p, u, pw := local.EffectiveAccess(tc.group)
		if p != tc.policy || u != tc.user || pw != tc.password {
			t.Errorf("group %+v: got %q user=%t password=%t", tc.group, p, u, pw)
		}
	}
	public := Site{Policy: "public"}
	if p, u, pw := public.EffectiveAccess(SiteGroup{ID: 1, Policy: "authenticated", UserAuth: true, PasswordAuth: true}); p != "public" || u || pw {
		t.Fatal("group must not restrict an already public site")
	}
}

func groupFixture(t *testing.T) (*Store, context.Context, string, Site) {
	t.Helper()
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set GATEWAY_STORE_TEST_DATABASE_URL to exercise migrated PostgreSQL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := &Store{DB: db}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	tag := fmt.Sprintf("groups-%d", time.Now().UnixNano())
	v := Site{Name: tag, PublicURL: "http://" + tag + ".test", UpstreamURL: "http://localhost", Enabled: true, Policy: "allowlist", UserAuth: true}
	if err := v.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	v, err = s.SaveSite(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.DeleteSite(ctx, v.ID); err != nil {
			t.Error(err)
		}
	})
	return s, ctx, tag, v
}

func TestAccessGroupLifecycle(t *testing.T) {
	s, ctx, tag, site := groupFixture(t)
	hash, err := HashPassword(tag)
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.SaveUser(ctx, User{Username: tag, Enabled: true, Role: "user"}, hash)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteUser(ctx, user.ID)
	userIDs := []int64{user.ID}
	g, err := s.SaveUserGroup(ctx, UserGroup{Name: tag, UserIDs: userIDs})
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteUserGroup(ctx, g.ID)
	second, err := s.SaveUserGroup(ctx, UserGroup{Name: tag + "-second"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteUserGroup(ctx, second.ID)
	if _, err = s.SaveUserGroup(ctx, UserGroup{Name: tag + "-bad", UserIDs: []int64{user.ID, user.ID}}); !errors.Is(err, ErrBadInput) {
		t.Fatalf("duplicate membership not rejected: %v", err)
	}
	profile, err := s.UserByID(ctx, user.ID)
	if err != nil || !slices.Equal(profile.UserGroupIDs, []int64{g.ID}) {
		t.Fatal("missing user group in profile", err)
	}
	profile.UserGroupIDs = append(profile.UserGroupIDs, second.ID)
	if _, err = s.SaveUserProfile(ctx, profile, "", nil, nil); err != nil {
		t.Fatal(err)
	}
	second, err = s.UserGroup(ctx, second.ID)
	if err != nil || !slices.Equal(second.UserIDs, userIDs) {
		t.Fatal("profile edit not reflected in group", err)
	}
	user.UserGroupIDs = nil
	saved, err := s.SaveUserProfile(ctx, user, "", nil, nil)
	if err != nil || !slices.Equal(saved.UserGroupIDs, profile.UserGroupIDs) {
		t.Fatal("legacy profile update lost groups", err)
	}
	groupIDs := []int64{g.ID}
	sg, err := s.SaveSiteGroup(ctx, SiteGroup{Name: tag, Policy: "allowlist", UserAuth: true, AllowedUserGroupIDs: groupIDs, SiteIDs: []int64{site.ID}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteSiteGroup(ctx, sg.ID)
	if _, err = s.SaveSiteGroup(ctx, SiteGroup{Name: tag + "-other", Policy: "public", SiteIDs: sg.SiteIDs}); !errors.Is(err, ErrBadInput) {
		t.Fatalf("group stole a site: %v", err)
	}
	if site.SiteGroupID != 0 || site.RequestLogMode != "basic" {
		t.Fatal("new site defaults")
	}
	site.SiteGroupSet = false
	site, err = s.SaveSiteAPI(ctx, site, nil, nil)
	if err != nil || site.SiteGroupID != sg.ID {
		t.Fatal("legacy site update lost its group", err)
	}
	_, token, err := s.Login(ctx, tag, tag)
	if err != nil {
		t.Fatal(err)
	}
	if name, allowed, age, err := s.OpenAccountSession(ctx, site.ID, user.ID, sessionID(token), tag); err != nil || name != tag || !allowed || age <= 0 {
		t.Fatal("initial account admission", err)
	}
	check := func(want bool) {
		t.Helper()
		if ok, err := s.CanAccess(ctx, site.ID, user.ID); err != nil || ok != want {
			t.Fatalf("permission got %v, want %v: %v", ok, want, err)
		}
		if ok, _, _, err := s.CheckSiteSession(ctx, site.ID, tag); err != nil || ok != want {
			t.Fatalf("existing session got %v, want %v: %v", ok, want, err)
		}
	}
	check(true)
	revision := func() int64 {
		t.Helper()
		var v int64
		if err := s.DB.QueryRowContext(ctx, "SELECT version FROM node_auth_revision WHERE singleton").Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := revision()
	revokeDuringAdmission(t, ctx, s, site.ID, g.ID, user.ID, sessionID(token), tag+"-racing")
	if revision() <= before {
		t.Fatal("membership change skipped remote cache invalidation")
	}
	check(false)
	sg.AllowedUserIDs = userIDs
	sg, err = s.SaveSiteGroup(ctx, sg)
	if err != nil {
		t.Fatal(err)
	}
	check(true)
	site.AllowedUserGroupIDs = []int64{second.ID}
	site.AllowedUserIDs = userIDs
	site, err = s.SaveSite(ctx, site)
	if err != nil {
		t.Fatal(err)
	}
	sg.AllowedUserIDs = []int64{}
	sg, err = s.SaveSiteGroup(ctx, sg)
	if err != nil {
		t.Fatal(err)
	}
	site.AllowedUserIDs = []int64{}
	site, err = s.SaveSite(ctx, site)
	if err != nil {
		t.Fatal(err)
	}
	check(true)
	site.Policy, site.UserAuth, site.PasswordAuth = "authenticated", false, true
	site.AllowedUserGroupIDs = []int64{}
	site, err = s.SaveSite(ctx, site)
	if err != nil || !slices.Equal(site.AllowedUserGroupIDs, []int64{second.ID}) {
		t.Fatal("disabled settings overwritten", err)
	}
	check(false)
	route, err := s.NodeSiteByDomain(ctx, SelfNodeID, site.Domain)
	if err != nil || !route.UserAuth || !route.PasswordAuth {
		t.Fatal("combined methods unavailable on node", err)
	}
	sg.Policy = "authenticated"
	sg.AllowedUserGroupIDs = []int64{}
	sg, err = s.SaveSiteGroup(ctx, sg)
	if err != nil || !slices.Equal(sg.AllowedUserGroupIDs, groupIDs) {
		t.Fatal("inactive group grants overwritten", err)
	}
	check(true)
	sg.Policy = "public"
	sg, err = s.SaveSiteGroup(ctx, sg)
	if err != nil {
		t.Fatal(err)
	}
	route, err = s.SiteByID(ctx, site.ID)
	if err != nil || route.Policy != "public" || route.UserAuth || route.PasswordAuth {
		t.Fatal("public group not applied", err)
	}
	if _, _, _, err = s.CheckSiteSession(ctx, site.ID, tag); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("public group retained session: %v", err)
	}
	sg.Policy = "allowlist"
	sg, err = s.SaveSiteGroupAPI(ctx, sg, nil, nil)
	if err != nil || !sg.UserAuth || !slices.Equal(sg.AllowedUserGroupIDs, groupIDs) {
		t.Fatal("group restore", err)
	}
	if err = s.DeleteUserGroup(ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	site, err = s.SiteForEdit(ctx, site.ID)
	if err != nil || len(site.AllowedUserGroupIDs) != 0 {
		t.Fatal("deleted group still in site", err)
	}
	if err = s.DeleteSiteGroup(ctx, sg.ID); err != nil {
		t.Fatal(err)
	}
	site, err = s.SiteForEdit(ctx, site.ID)
	if err != nil || site.SiteGroupID != 0 || site.UserAuth || !site.PasswordAuth {
		t.Fatal("deleting a group altered the local policy", err)
	}
}

// Revoke through a membership only. No site row changes during this write,
// so a FOR SHARE OF sites alone would still allow a late session insert.
func revokeDuringAdmission(t *testing.T, ctx context.Context, s *Store, siteID, groupID, userID int64, controlID, sessionHash string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = lockMemberships(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err = membersByGroup.replace(ctx, tx, groupID, []int64{}); err != nil {
		t.Fatal(err)
	}

	type outcome struct {
		allowed bool
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		_, allowed, _, err := s.OpenAccountSession(ctx, siteID, userID, controlID, sessionHash)
		done <- outcome{allowed, err}
	}()
	// Observe an actual waiter instead of assuming a sleep is long enough
	// for PostgreSQL to have taken an authorization snapshot.
	for {
		var waiting bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_locks
			WHERE locktype='advisory' AND classid=0 AND objid::bigint=$1
			  AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
			  AND mode='ShareLock' AND NOT granted)`, membershipLockID).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case early := <-done:
			t.Fatalf("issuance did not wait for revocation: %+v", early)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	result := <-done
	if result.err != nil || result.allowed {
		t.Fatalf("admission after revocation: %+v", result)
	}
	if _, _, _, err := s.CheckSiteSession(ctx, siteID, sessionHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("stale account session inserted", err)
	}
}

func TestSiteGroupPasswordLifecycle(t *testing.T) {
	s, ctx, tag, site := groupFixture(t)
	s2, ctx2, _, other := groupFixture(t)
	group, err := s.SaveSiteGroup(ctx, SiteGroup{Name: tag, Policy: "allowlist", PasswordAuth: true, SiteIDs: []int64{site.ID, other.ID}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteSiteGroup(ctx, group.ID)
	p, err := s.CreateSiteGroupPassword(ctx, group.ID, "visitor", tag, nil)
	if err != nil || p.SiteID != 0 || p.SiteGroupID != group.ID {
		t.Fatal("password owner", err)
	}
	if _, err := s.RevealSitePassword(ctx, site.ID, p.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("site reveal crossed ownership", err)
	}
	if secret, err := s.RevealSiteGroupPassword(ctx, group.ID, p.ID); err != nil || secret != tag {
		t.Fatal("group reveal", err)
	}
	if _, err := s.CreateSiteGroupPassword(ctx, group.ID, "same", tag, nil); !errors.Is(err, ErrDuplicateSitePassword) {
		t.Fatal("duplicate group password", err)
	}
	local, err := s.CreateSitePassword(ctx, site.ID, "local", tag, nil)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := s.OpenPasswordSession(ctx, site.ID, tag, tag); err != nil || id != p.ID {
		t.Fatal("inactive local credential blocked group login", err)
	}
	if id, err := s2.OpenPasswordSession(ctx2, other.ID, tag, tag+"-other"); err != nil || id != p.ID {
		t.Fatal("group credential unavailable on second site", err)
	}
	if ok, _, _, err := s.CheckSiteSession(ctx, other.ID, tag); ok || !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("session escaped site scope", err)
	}
	headers := &IdentityHeaders{Enabled: true, Password: IdentityHeader{Enabled: true}}
	ok, principal, err := s.SiteSessionIdentity(ctx, site.ID, tag, headers)
	if !ok || err != nil || principal.Method != "password" || principal.PasswordID != p.ID || principal.PasswordValue != tag {
		t.Fatal("wrong identity", err)
	}
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO audit_events(kind,result,method,site_id,site_domain,username,reason,password_id)
  VALUES('site_password','success','password',$1,$2,'','',$3)`, site.ID, site.Domain, p.ID); err != nil {
		t.Fatal(err)
	}
	site, err = s.SiteForEdit(ctx, site.ID)
	if err != nil {
		t.Fatal(err)
	}
	site.PasswordAuth = true
	site, err = s.SaveSite(ctx, site)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := s.OpenPasswordSession(ctx, site.ID, tag, tag+"-local"); err != nil || id != local.ID {
		t.Fatal("local and group collision", err)
	}
	site.SiteGroupID = 0
	site, err = s.SaveSite(ctx, site)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.CheckSiteSession(ctx, site.ID, tag); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("orphaned group login", err)
	}
	if ok, _, _, err := s.CheckSiteSession(ctx, site.ID, tag+"-local"); !ok || err != nil {
		t.Fatal("local login revoked", err)
	}
	if ok, _, _, err := s.CheckSiteSession(ctx, other.ID, tag+"-other"); !ok || err != nil {
		t.Fatal("other site login revoked", err)
	}
	if err := s.UpdateSiteGroupPassword(ctx, group.ID, p.ID, "visitor", false, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.CheckSiteSession(ctx, other.ID, tag+"-other"); !errors.Is(err, ErrSitePasswordDisabled) {
		t.Fatal("group disable", err)
	}
	if err := s.DeleteSiteGroup(ctx, group.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenPasswordSession(ctx, other.ID, tag, tag+"-after"); !errors.Is(err, ErrSitePasswordInvalid) {
		t.Fatal("group login after deletion", err)
	}
	if secret, err := s.RevealHistoricalSitePassword(ctx, site.ID, p.ID); err != nil || secret != tag {
		t.Fatal("historical group reveal failed", err)
	}
	if _, err := s.RevealHistoricalSitePassword(ctx, other.ID, p.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("historical group reveal ignored login site", err)
	}
}
