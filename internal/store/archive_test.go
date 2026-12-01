package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// Run against a migrated test database with an existing administrator.
func TestArchivedIdentities(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set GATEWAY_STORE_TEST_DATABASE_URL for the soft-delete regression")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	s := Store{DB: db}
	tag := fmt.Sprintf("archive-%d", time.Now().UnixNano())
	hash, err := HashPassword("fixture-old")
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.SaveUser(ctx, User{Username: tag, Role: "user", Enabled: true}, hash)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := s.Login(ctx, tag, "fixture-old")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/", nil)
	request.AddCookie(&http.Cookie{Name: ControlCookie, Value: token})
	_, sid, err := s.ControlSession(ctx, request)
	if err != nil {
		t.Fatal(err)
	}

	v := Site{Name: tag, PublicURL: "http://" + tag + ".test", Aliases: []string{"http://" + tag + "-alias.test:8089"}, UpstreamURL: "http://localhost", Enabled: true, Policy: "allowlist", UserAuth: true, PasswordAuth: true, AllowedUserIDs: []int64{old.ID}}
	if err = v.Normalize("control.test"); err != nil {
		t.Fatal(err)
	}
	v, err = s.SaveSite(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	key := tag + "-account"
	if _, err = db.ExecContext(ctx, `INSERT INTO site_sessions(id,site_id,control_id,expires_at) VALUES ($1,$2,$3,now()+interval '1 hour')`, key, v.ID, sid); err != nil {
		t.Fatal(err)
	}
	if ok, _, _, err := s.CheckSiteSession(ctx, v.ID, key); err != nil || !ok {
		t.Fatalf("before archive: %v %v", ok, err)
	}

	alias := v.Aliases[0]
	v.Aliases = []string{}
	v.AllowedUserIDs = []int64{}
	if _, err = s.SaveSite(ctx, v); err != nil {
		t.Fatal(err)
	}
	if ok, _, _, err := s.CheckSiteSession(ctx, v.ID, key); err != nil || ok {
		t.Fatalf("removed grant: %v %v", ok, err)
	}
	v.Aliases = []string{alias}
	v.AllowedUserIDs = []int64{old.ID}
	if _, err = s.SaveSite(ctx, v); err != nil {
		t.Fatal(err)
	}

	// Re-adding a binding creates a new current row; it does not change the archived one.
	var bindingHistory, grantHistory int
	if err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM site_origins WHERE site_id=$1 AND origin=$2),
        (SELECT count(*) FROM site_grants WHERE site_id=$1 AND user_id=$3)`, v.ID, alias, old.ID).Scan(&bindingHistory, &grantHistory); err != nil || bindingHistory != 2 || grantHistory != 2 {
		t.Fatalf("binding history: %d/%d %v", bindingHistory, grantHistory, err)
	}

	// Concurrent re-grant and deletion must finish with no active grant.
	writeDone := make(chan error, 1)
	go func() { _, err := s.SaveSite(ctx, v); writeDone <- err }()
	if err = s.DeleteUser(ctx, old.ID); err != nil {
		t.Fatal(err)
	}
	if err = <-writeDone; err != nil && !errors.Is(err, ErrBadInput) {
		t.Fatal(err)
	}
	if _, _, err = s.ControlSession(ctx, request); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("archived user's browser session: %v", err)
	}
	if _, _, _, err = s.CheckSiteSession(ctx, v.ID, key); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("archived user's site session: %v", err)
	}
	if _, err = s.SaveUser(ctx, old, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("resurrected archived user: %v", err)
	}
	if _, err = s.SaveSite(ctx, v); !errors.Is(err, ErrBadInput) {
		t.Fatalf("re-granted archived user: %v", err)
	}
	hash, err = HashPassword("fixture-new")
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := s.SaveUser(ctx, User{Username: tag, Role: "user", Enabled: true}, hash)
	if err != nil || replacement.ID == old.ID {
		t.Fatalf("reuse username: %v", err)
	}
	if _, _, err = s.Login(ctx, tag, "fixture-old"); !errors.Is(err, ErrCredentials) {
		t.Fatalf("old credentials: %v", err)
	}
	if ok, err := s.CanAccess(ctx, v.ID, replacement.ID); err != nil || ok {
		t.Fatalf("reused username inherited grant: %v %v", ok, err)
	}

	p, err := s.CreateSitePassword(ctx, v.ID, "old", "fixture-site", nil)
	if err != nil {
		t.Fatal(err)
	}
	pwdSession := tag + "-password"
	if _, err = s.OpenPasswordSession(ctx, v.ID, "fixture-site", pwdSession); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteSitePassword(ctx, v.ID, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RevealSitePassword(ctx, v.ID, p.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("active password reveal after deletion: %v", err)
	}
	if secret, err := s.RevealHistoricalSitePassword(ctx, v.ID, p.ID); err != nil || secret != "fixture-site" {
		t.Fatalf("audit reveal: %v", err)
	}
	newPassword, err := s.CreateSitePassword(ctx, v.ID, "new", "fixture-site", nil)
	if err != nil || newPassword.ID == p.ID {
		t.Fatalf("reuse password: %v", err)
	}
	if _, _, _, err = s.CheckSiteSession(ctx, v.ID, pwdSession); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("archived password session: %v", err)
	}

	if err = s.DeleteSite(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SiteByID(ctx, v.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("archived IDP client: %v", err)
	}
	if _, err = s.SiteByDomain(ctx, v.Domain); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("archived route: %v", err)
	}
	if _, err = s.SaveSite(ctx, v); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("resurrected site: %v", err)
	}
	if _, err = s.CreateSitePassword(ctx, v.ID, "stale", "other", nil); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("created orphan credential: %v", err)
	}
	oldSiteID := v.ID
	v.ID = 0
	v.AllowedUserIDs = []int64{}
	v, err = s.SaveSite(ctx, v)
	if err != nil || v.ID == oldSiteID {
		t.Fatalf("reuse site origins: %v", err)
	}
	routed, err := s.SiteByDomain(ctx, tag+"-alias.test")
	if err != nil || routed.ID != v.ID {
		t.Fatalf("reassigned alias: %v", err)
	}
	if err = s.DeleteSite(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteUser(ctx, replacement.ID); err != nil {
		t.Fatal(err)
	}
	var archivedUsers, archivedSites int
	if err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM users WHERE username=$1 AND deleted_at IS NOT NULL),
        (SELECT count(*) FROM sites WHERE name=$1 AND deleted_at IS NOT NULL)`, tag).Scan(&archivedUsers, &archivedSites); err != nil || archivedUsers != 2 || archivedSites != 2 {
		t.Fatalf("lost history: %d users, %d sites, %v", archivedUsers, archivedSites, err)
	}
}
