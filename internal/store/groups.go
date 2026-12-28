package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"homelab-gateway/internal/audit"
)

type UserGroup struct {
	ID      int64   `json:"id"`
	Name    string  `json:"name"`
	UserIDs []int64 `json:"user_ids"`
}

type SiteGroup struct {
	ID                  int64   `json:"id"`
	Name                string  `json:"name"`
	Policy              string  `json:"policy"`
	UserAuth            bool    `json:"user_auth"`
	PasswordAuth        bool    `json:"password_auth"`
	AllowedUserIDs      []int64 `json:"allowed_user_ids"`
	AllowedUserGroupIDs []int64 `json:"allowed_user_group_ids"`
	SiteIDs             []int64 `json:"site_ids"`
	ActivePasswordCount int     `json:"active_password_count"`
	private             privateAccess
}

func (g SiteGroup) access() Site {
	return Site{ID: g.ID, Policy: g.Policy, UserAuth: g.UserAuth, PasswordAuth: g.PasswordAuth, private: g.private}
}

func (g SiteGroup) PrivateAccess() (string, bool, bool) { return g.access().PrivateAccess() }

// EffectiveAccess combines the active methods. User and group memberships
// themselves are checked against the current policy by site_account_allowed.
func (s Site) EffectiveAccess(g SiteGroup) (policy string, user, password bool) {
	if g.ID == 0 {
		return s.Policy, s.UserAuth, s.PasswordAuth
	}
	if s.Policy == "public" || g.Policy == "public" {
		return "public", false, false
	}
	policy = "allowlist"
	if (s.UserAuth && s.Policy == "authenticated") || (g.UserAuth && g.Policy == "authenticated") {
		policy = "authenticated"
	}
	return policy, s.UserAuth || g.UserAuth, s.PasswordAuth || g.PasswordAuth
}

type rowScanner interface{ Scan(...any) error }

func groupList[T any](ctx context.Context, db *sql.DB, query string, scan func(rowScanner) (T, error)) ([]T, error) {
	rows, err := db.QueryContext(ctx, query+" ORDER BY g.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		g, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

const userGroupsSQL = `SELECT g.id,g.name,
 (SELECT COALESCE(json_agg(user_id ORDER BY user_id),'[]') FROM user_group_members WHERE user_group_id=g.id)
 FROM user_groups g WHERE g.deleted_at IS NULL`

func scanUserGroup(row rowScanner) (UserGroup, error) {
	var g UserGroup
	var ids []byte
	if err := row.Scan(&g.ID, &g.Name, &ids); err != nil {
		return UserGroup{}, err
	}
	err := json.Unmarshal(ids, &g.UserIDs)
	return g, err
}

func (s *Store) UserGroups(ctx context.Context) ([]UserGroup, error) {
	return groupList(ctx, s.DB, userGroupsSQL, scanUserGroup)
}
func (s *Store) UserGroup(ctx context.Context, id int64) (UserGroup, error) {
	return scanUserGroup(s.DB.QueryRowContext(ctx, userGroupsSQL+" AND g.id=$1", id))
}

const siteGroupsSQL = `SELECT g.id,g.name,g.policy,g.user_auth,g.password_auth,
 COALESCE(g.private_policy,'allowlist'),COALESCE(g.private_user_auth,true),COALESCE(g.private_password_auth,false),
 (SELECT COALESCE(json_agg(user_id ORDER BY user_id),'[]') FROM site_group_users WHERE site_group_id=g.id),
 (SELECT COALESCE(json_agg(user_group_id ORDER BY user_group_id),'[]') FROM site_group_user_groups WHERE site_group_id=g.id),
 (SELECT COALESCE(json_agg(id ORDER BY id),'[]') FROM sites WHERE site_group_id=g.id AND deleted_at IS NULL),
 (SELECT count(*) FROM site_passwords WHERE site_group_id=g.id AND deleted_at IS NULL AND enabled AND (expires_at IS NULL OR expires_at>now()))
 FROM site_groups g WHERE g.deleted_at IS NULL`

func scanSiteGroup(row rowScanner) (SiteGroup, error) {
	var g SiteGroup
	var users, groups, sites []byte
	if err := row.Scan(&g.ID, &g.Name, &g.Policy, &g.UserAuth, &g.PasswordAuth, &g.private.policy, &g.private.user, &g.private.password, &users, &groups, &sites, &g.ActivePasswordCount); err != nil {
		return SiteGroup{}, err
	}
	if err := json.Unmarshal(users, &g.AllowedUserIDs); err != nil {
		return SiteGroup{}, err
	}
	if err := json.Unmarshal(groups, &g.AllowedUserGroupIDs); err != nil {
		return SiteGroup{}, err
	}
	err := json.Unmarshal(sites, &g.SiteIDs)
	return g, err
}

func (s *Store) SiteGroups(ctx context.Context) ([]SiteGroup, error) {
	return groupList(ctx, s.DB, siteGroupsSQL, scanSiteGroup)
}
func (s *Store) SiteGroup(ctx context.Context, id int64) (SiteGroup, error) {
	return scanSiteGroup(s.DB.QueryRowContext(ctx, siteGroupsSQL+" AND g.id=$1", id))
}

// Memberships can be edited from either side. Share the existing last-admin
// lock across administrative writes so cross-edits never lock in reverse.
const membershipLockID int64 = 78291437

func lockMemberships(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", membershipLockID)
	return err
}

func validGroupName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 160 {
		return "", fmt.Errorf("%w: 组名须为 1 到 160 字节", ErrBadInput)
	}
	return name, nil
}

// These identifiers are private constants. All user-supplied IDs are bound
// as parameters; nil preserves the previous list and [] explicitly clears it.
type membership struct{ table, owner, target, resource string }

var (
	membersByUser     = membership{"user_group_members", "user_id", "user_group_id", "user_groups"}
	membersByGroup    = membership{"user_group_members", "user_group_id", "user_id", "users"}
	grantsBySite      = membership{"site_user_groups", "site_id", "user_group_id", "user_groups"}
	usersBySiteGroup  = membership{"site_group_users", "site_group_id", "user_id", "users"}
	groupsBySiteGroup = membership{"site_group_user_groups", "site_group_id", "user_group_id", "user_groups"}
)

func (m membership) replace(ctx context.Context, tx *sql.Tx, id int64, ids []int64) error {
	if ids == nil {
		return nil
	}
	q := fmt.Sprintf(`SELECT count(*) FROM (SELECT id FROM %s WHERE id=ANY($1::bigint[]) AND deleted_at IS NULL ORDER BY id FOR SHARE) live`, m.resource)
	var count int
	if err := tx.QueryRowContext(ctx, q, ids).Scan(&count); err != nil {
		return err
	}
	if count != len(ids) {
		return fmt.Errorf("%w: 选中的用户或用户组已不存在或重复", ErrBadInput)
	}
	q = fmt.Sprintf("DELETE FROM %s WHERE %s=$1 AND NOT (%s=ANY($2::bigint[]))", m.table, m.owner, m.target)
	if _, err := tx.ExecContext(ctx, q, id, ids); err != nil {
		return err
	}
	q = fmt.Sprintf("INSERT INTO %s(%s,%s) SELECT $1,unnest($2::bigint[]) ON CONFLICT DO NOTHING", m.table, m.owner, m.target)
	_, err := tx.ExecContext(ctx, q, id, ids)
	return err
}

func (s *Store) SaveUserGroup(ctx context.Context, g UserGroup) (UserGroup, error) {
	name, err := validGroupName(g.Name)
	if err != nil {
		return UserGroup{}, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserGroup{}, err
	}
	defer tx.Rollback()
	if err := lockMemberships(ctx, tx); err != nil {
		return UserGroup{}, err
	}
	if g.ID == 0 {
		err = tx.QueryRowContext(ctx, "INSERT INTO user_groups(name) VALUES($1) RETURNING id", name).Scan(&g.ID)
	} else {
		err = tx.QueryRowContext(ctx, "UPDATE user_groups SET name=$2 WHERE id=$1 AND deleted_at IS NULL RETURNING id", g.ID, name).Scan(&g.ID)
	}
	if err != nil {
		return UserGroup{}, err
	}
	if err := membersByGroup.replace(ctx, tx, g.ID, g.UserIDs); err != nil {
		return UserGroup{}, err
	}
	g, err = scanUserGroup(tx.QueryRowContext(ctx, userGroupsSQL+" AND g.id=$1", g.ID))
	if err != nil {
		return UserGroup{}, err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("user_ids=%v", g.UserIDs))
	return g, audit.CommitManagement(ctx, tx, g.ID, 0, g.Name)
}

func (s *Store) DeleteUserGroup(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockMemberships(ctx, tx); err != nil {
		return err
	}
	var name string
	if err := tx.QueryRowContext(ctx, "UPDATE user_groups SET deleted_at=now() WHERE id=$1 AND deleted_at IS NULL RETURNING name", id).Scan(&name); err != nil {
		return err
	}
	for _, table := range []string{"user_group_members", "site_user_groups", "site_group_user_groups"} {
		if _, err = tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE user_group_id=$1", id); err != nil {
			return err
		}
	}
	return audit.CommitManagement(ctx, tx, id, 0, name)
}

func (s *Store) SaveSiteGroup(ctx context.Context, g SiteGroup) (SiteGroup, error) {
	return s.SaveSiteGroupAPI(ctx, g, &g.UserAuth, &g.PasswordAuth)
}

func (s *Store) SaveSiteGroupAPI(ctx context.Context, g SiteGroup, user, password *bool) (SiteGroup, error) {
	name, err := validGroupName(g.Name)
	if err != nil {
		return SiteGroup{}, err
	}
	if g.Policy != "" && g.Policy != "public" && g.Policy != "authenticated" && g.Policy != "allowlist" {
		return SiteGroup{}, fmt.Errorf("%w: 网站组权限模式错误", ErrBadInput)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return SiteGroup{}, err
	}
	defer tx.Rollback()
	if err := lockMemberships(ctx, tx); err != nil {
		return SiteGroup{}, err
	}
	old := SiteGroup{Policy: "allowlist", UserAuth: true}
	if g.ID != 0 {
		old, err = scanSiteGroup(tx.QueryRowContext(ctx, siteGroupsSQL+" AND g.id=$1 FOR UPDATE OF g", g.ID))
		if err != nil {
			return SiteGroup{}, err
		}
	}
	if g.Policy == "" {
		g.Policy = old.Policy
	}
	access := g.access()
	access.resolveAccess(old.access(), user, password)
	if err = access.ValidateAuth(); err != nil {
		return SiteGroup{}, err
	}
	args := []any{name, access.Policy, access.UserAuth, access.PasswordAuth}
	if access.Policy == "public" {
		args = append(args, access.private.policy, access.private.user, access.private.password)
	} else {
		args = append(args, nil, nil, nil)
	}
	stmt := `INSERT INTO site_groups(name,policy,user_auth,password_auth,private_policy,private_user_auth,private_password_auth)
 VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`
	if g.ID != 0 {
		stmt = `UPDATE site_groups SET name=$1,policy=$2,user_auth=$3,password_auth=$4,private_policy=$5,
          private_user_auth=$6,private_password_auth=$7 WHERE id=$8 AND deleted_at IS NULL RETURNING id`
		args = append(args, g.ID)
	}
	replaceGrants := g.ID == 0 || (access.UserAuth && access.Policy == "allowlist")
	if err = tx.QueryRowContext(ctx, stmt, args...).Scan(&g.ID); err != nil {
		return SiteGroup{}, err
	}
	if replaceGrants {
		if err := usersBySiteGroup.replace(ctx, tx, g.ID, g.AllowedUserIDs); err != nil {
			return SiteGroup{}, err
		}
		if err := groupsBySiteGroup.replace(ctx, tx, g.ID, g.AllowedUserGroupIDs); err != nil {
			return SiteGroup{}, err
		}
	}
	if g.SiteIDs != nil {
		if err := assignSites(ctx, tx, g.ID, g.SiteIDs); err != nil {
			return SiteGroup{}, err
		}
	}
	g, err = scanSiteGroup(tx.QueryRowContext(ctx, siteGroupsSQL+" AND g.id=$1", g.ID))
	if err != nil {
		return SiteGroup{}, err
	}
	if err = pruneInactiveMethods(ctx, tx, append(old.SiteIDs, g.SiteIDs...)); err != nil {
		return SiteGroup{}, err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("policy=%s user_auth=%t password_auth=%t allowed_user_ids=%v allowed_user_group_ids=%v site_ids=%v", g.Policy, g.UserAuth, g.PasswordAuth, g.AllowedUserIDs, g.AllowedUserGroupIDs, g.SiteIDs))
	return g, audit.CommitManagement(ctx, tx, g.ID, 0, g.Name)
}

func assignSites(ctx context.Context, tx *sql.Tx, id int64, ids []int64) error {
	var count int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT id FROM sites WHERE id=ANY($2::bigint[]) AND deleted_at IS NULL AND NOT is_control
 AND (site_group_id IS NULL OR site_group_id=$1) ORDER BY id FOR UPDATE) live`, id, ids).Scan(&count)
	if err != nil {
		return err
	}
	if count != len(ids) {
		return fmt.Errorf("%w: 所选站点不存在、重复或已属于其他网站组", ErrBadInput)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE sites SET site_group_id=NULL WHERE site_group_id=$1 AND NOT(id=ANY($2::bigint[]))`, id, ids); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE sites SET site_group_id=$1 WHERE id=ANY($2::bigint[]) AND site_group_id IS NULL`, id, ids)
	return err
}

// A session tied to a removed group password must not become valid again
// when the site later rejoins. Account access remains dynamically evaluated.
func pruneInactiveMethods(ctx context.Context, tx *sql.Tx, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM site_sessions ss USING sites s LEFT JOIN site_groups g ON g.id=s.site_group_id
 WHERE ss.site_id=s.id AND s.id=ANY($1::bigint[]) AND (
   NOT s.enabled OR s.policy='public' OR g.policy='public'
   OR (ss.control_id IS NOT NULL AND NOT s.user_auth AND NOT COALESCE(g.user_auth,false))
   OR (ss.site_password_id IS NOT NULL AND NOT EXISTS (
     SELECT FROM site_passwords p WHERE p.id=ss.site_password_id AND
      ((p.site_id=s.id AND s.password_auth) OR (p.site_group_id=g.id AND g.password_auth)))))`, ids)
	return err
}

func (s *Store) DeleteSiteGroup(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockMemberships(ctx, tx); err != nil {
		return err
	}
	g, err := scanSiteGroup(tx.QueryRowContext(ctx, siteGroupsSQL+" AND g.id=$1 FOR UPDATE OF g", id))
	if err != nil {
		return err
	}
	for _, q := range []string{
		"UPDATE site_groups SET deleted_at=now() WHERE id=$1",
		"UPDATE sites SET site_group_id=NULL WHERE site_group_id=$1",
		"DELETE FROM site_group_users WHERE site_group_id=$1",
		"DELETE FROM site_group_user_groups WHERE site_group_id=$1",
		"UPDATE site_passwords SET enabled=false,deleted_at=now() WHERE site_group_id=$1 AND deleted_at IS NULL",
	} {
		if _, err = tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	if err := pruneInactiveMethods(ctx, tx, g.SiteIDs); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, 0, g.Name)
}
