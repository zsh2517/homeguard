package console

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"homelab-gateway/internal/store"
)

// The editor and the list show each independent source. An inactive roster
// must stay editable, but must never enter the effective filter.
type userGroupRow struct {
	store.UserGroup
	Members, MemberIDs string
}

type permissionDirectory struct {
	users       []store.User
	groups      []userGroupRow
	sites       []store.SiteGroup
	names       map[int64]string
	members     map[int64]userGroupRow
	bySiteGroup map[int64]store.SiteGroup
}

func (c console) permissionDirectory(ctx context.Context) (permissionDirectory, error) {
	users, err := c.store.Users(ctx)
	if err != nil {
		return permissionDirectory{}, err
	}
	groups, err := c.store.UserGroups(ctx)
	if err != nil {
		return permissionDirectory{}, err
	}
	sites, err := c.store.SiteGroups(ctx)
	if err != nil {
		return permissionDirectory{}, err
	}
	return newDirectory(users, groups, sites), nil
}

func newDirectory(users []store.User, groups []store.UserGroup, sites []store.SiteGroup) permissionDirectory {
	d := permissionDirectory{users: users, sites: sites, names: map[int64]string{}, members: map[int64]userGroupRow{}, bySiteGroup: map[int64]store.SiteGroup{}}
	for _, u := range users {
		d.names[u.ID] = u.Username
		if !u.Enabled {
			d.names[u.ID] += "（已停用）"
		}
	}
	for _, g := range groups {
		row := userGroupRow{g, namesOf(g.UserIDs, d.names), idList(g.UserIDs)}
		d.groups = append(d.groups, row)
		d.members[g.ID] = row
	}
	for _, g := range sites {
		d.bySiteGroup[g.ID] = g
	}
	return d
}

func namesOf(ids []int64, names map[int64]string) string {
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		if name := names[id]; name != "" {
			result = append(result, name)
		}
	}
	return strings.Join(result, "、")
}

func idList(ids []int64) string {
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = strconv.FormatInt(id, 10)
	}
	return strings.Join(values, " ")
}

func selectedIDs(form url.Values, field string) ([]int64, error) {
	result := make([]int64, 0, len(form[field]))
	for _, raw := range form[field] {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 1 {
			return nil, fmt.Errorf("%w: 请选择有效的成员", store.ErrBadInput)
		}
		result = append(result, id)
	}
	return result, nil
}

type grantSummary struct {
	// Text is compact enough for a row. Detail names every group member.
	Text, Detail, Mode, Direct, Groups, Accounts string
	Password                                     bool
}

func (d permissionDirectory) summary(policy string, account, password bool, users, groups []int64, active int, fallback []string) grantSummary {
	if policy == "public" {
		return grantSummary{Text: "公开", Detail: "公开，任何人均可访问", Mode: "public", Accounts: "*", Groups: "*"}
	}
	s := grantSummary{Mode: "off", Password: password}
	var brief, full []string
	if account && policy == "authenticated" {
		brief, full = []string{"所有已登录用户"}, []string{"所有已登录用户"}
		s.Mode, s.Accounts, s.Groups = "authenticated", "*", "*"
	} else if account {
		s.Mode = "allowlist"
		ids := append([]int64(nil), users...)
		s.Direct, s.Groups = idList(users), idList(groups)
		names := namesOf(users, d.names)
		if names == "" && len(fallback) > 0 {
			names = strings.Join(fallback, "、")
		}
		if names != "" {
			brief = append(brief, "指定："+names)
			full = append(full, fmt.Sprintf("指定用户（%d）%s", max(len(users), len(fallback)), names))
		} else if len(groups) == 0 {
			brief = append(brief, "未指定用户")
			full = append(full, "指定用户（0）")
		}
		for _, id := range groups {
			g, ok := d.members[id]
			if !ok {
				continue
			}
			ids = append(ids, g.UserIDs...)
			brief = append(brief, "用户组："+g.Name)
			roster := g.Members
			if roster == "" {
				roster = "空组"
			}
			full = append(full, "用户组「"+g.Name+"」："+roster)
		}
		s.Accounts = idList(ids)
	}
	if password {
		brief = append(brief, fmt.Sprintf("独立密码（%d）", active))
		full = append(full, fmt.Sprintf("有效独立密码（%d）", active))
	}
	s.Text, s.Detail = strings.Join(brief, " · "), strings.Join(full, "；")
	return s
}

func (d permissionDirectory) groupSummary(g store.SiteGroup) grantSummary {
	return d.summary(g.Policy, g.UserAuth, g.PasswordAuth, g.AllowedUserIDs, g.AllowedUserGroupIDs, g.ActivePasswordCount, nil)
}
func (d permissionDirectory) siteSummary(s store.Site) grantSummary {
	return d.summary(s.Policy, s.UserAuth, s.PasswordAuth, s.AllowedUserIDs, s.AllowedUserGroupIDs, s.ActivePasswordCount, s.AllowedUsernames)
}

type siteGroupRow struct {
	store.SiteGroup
	Grant   grantSummary
	Members string
}

func (d permissionDirectory) siteGroupRows(sites []store.Site) []siteGroupRow {
	names := make(map[int64]string)
	for _, s := range sites {
		names[s.ID] = s.Name + " (" + s.Domain + ")"
	}
	rows := make([]siteGroupRow, 0, len(d.sites))
	for _, g := range d.sites {
		rows = append(rows, siteGroupRow{g, d.groupSummary(g), namesOf(g.SiteIDs, names)})
	}
	return rows
}

func (d permissionDirectory) describe(row *siteRow) {
	g := d.bySiteGroup[row.SiteGroupID]
	row.Local = d.siteSummary(row.Site)
	row.GroupName = g.Name
	if g.ID > 0 {
		row.Inherited = d.groupSummary(g)
	}
	policy, account, password := row.Site.EffectiveAccess(g)
	if policy == "public" {
		row.Access = "public"
	} else {
		row.Access = "private"
		if account {
			row.Access += " user"
		}
		if password {
			row.Access += " password"
		}
		row.NoPassword = !account && password && (!row.Local.Password || row.ActivePasswordCount == 0) &&
			(!row.Inherited.Password || g.ActivePasswordCount == 0)
	}
	row.Accounts = strings.TrimSpace(row.Local.Accounts + " " + row.Inherited.Accounts)
	row.GroupIDs = strings.TrimSpace(row.Local.Groups + " " + row.Inherited.Groups)
}
