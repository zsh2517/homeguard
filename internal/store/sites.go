package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type Site struct {
	ID                  int64    `json:"id"`
	Name                string   `json:"name"`
	Domain              string   `json:"domain"`
	PublicURL           string   `json:"public_url"`
	Aliases             []string `json:"aliases"`
	UpstreamURL         string   `json:"upstream_url"`
	UpstreamHostMode    string   `json:"upstream_host_mode"`
	UpstreamHost        string   `json:"upstream_host"`
	Policy              string   `json:"policy"`
	AccessLogMode       string   `json:"access_log_mode"`
	UserAuth            bool     `json:"user_auth"`
	PasswordAuth        bool     `json:"password_auth"`
	Enabled             bool     `json:"enabled"`
	InsecureSkipVerify  bool     `json:"insecure_skip_verify"`
	AllowedUserIDs      []int64  `json:"allowed_user_ids"`
	AllowedUsernames    []string `json:"allowed_usernames"`
	ActivePasswordCount int      `json:"active_password_count"`
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validCustomHost(value string) bool {
	u, err := url.Parse("http://" + value)
	if err != nil || u.Host != value || !validHost(u) {
		return false
	}
	// Brackets are required for IPv6 literals and invalid for DNS names.
	return strings.HasPrefix(value, "[") == strings.Contains(u.Hostname(), ":")
}

func validHost(u *url.URL) bool {
	if u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if net.ParseIP(h) != nil {
		return true
	}
	if len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !dnsLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func normalizeOrigin(raw, controlDomain string) (domain, origin string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || !validHost(u) || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return "", "", errors.New("site address must be an HTTP origin such as http://nas.home:8080")
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if h == strings.ToLower(strings.TrimSuffix(controlDomain, ".")) {
		return "", "", errors.New("control plane domain is reserved")
	}
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(h, port)
	} else if strings.Contains(h, ":") {
		u.Host = "[" + h + "]"
	} else {
		u.Host = h
	}
	u.Path = ""
	u.RawPath = ""
	return h, u.String(), nil
}

func (v *Site) Normalize(controlDomain string) error {
	v.Name = strings.TrimSpace(v.Name)
	if v.Name == "" || len(v.Name) > 160 {
		return errors.New("site name must contain 1 to 160 bytes")
	}
	var err error
	v.Domain, v.PublicURL, err = normalizeOrigin(v.PublicURL, controlDomain)
	if err != nil {
		return err
	}
	if v.Aliases != nil {
		seenDomains := map[string]bool{v.Domain: true}
		aliases := make([]string, 0, len(v.Aliases))
		for _, raw := range v.Aliases {
			domain, origin, err := normalizeOrigin(raw, controlDomain)
			if err != nil {
				return err
			}
			if seenDomains[domain] {
				return fmt.Errorf("duplicate site hostname %q", domain)
			}
			seenDomains[domain] = true
			aliases = append(aliases, origin)
		}
		v.Aliases = aliases
	}
	upstream, err := url.Parse(v.UpstreamURL)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || !validHost(upstream) || upstream.RawQuery != "" || upstream.ForceQuery || upstream.Fragment != "" {
		return errors.New("upstream_url must be an HTTP or HTTPS URL with an optional base path")
	}
	if upstream.Scheme != "https" && v.InsecureSkipVerify {
		return errors.New("certificate verification applies only to HTTPS upstreams")
	}
	switch v.UpstreamHostMode {
	case "":
		v.UpstreamHostMode = "upstream"
		fallthrough
	case "upstream", "request":
		v.UpstreamHost = ""
	case "custom":
		if !validCustomHost(v.UpstreamHost) {
			return errors.New("upstream_host must be a hostname or IP with an optional port")
		}
	default:
		return errors.New("upstream_host_mode must be upstream, request or custom")
	}
	if v.Policy == "" {
		v.Policy = "allowlist"
	}
	if v.Policy != "allowlist" && v.Policy != "authenticated" && v.Policy != "public" {
		return errors.New("unknown access policy")
	}
	if _, err := resolveAccessLogMode(v.AccessLogMode, "off"); err != nil {
		return err
	}
	seen := map[int64]bool{}
	for _, id := range v.AllowedUserIDs {
		if id < 1 || seen[id] {
			return errors.New("allowed_user_ids must contain unique positive IDs")
		}
		seen[id] = true
	}
	if v.AllowedUserIDs == nil {
		v.AllowedUserIDs = []int64{}
	}
	return nil
}

func (v Site) ValidateAuth() error {
	if v.Policy != "public" && !v.UserAuth && !v.PasswordAuth {
		return fmt.Errorf("%w: 非公开站点至少需要选择一种认证方式", ErrBadInput)
	}
	return nil
}

// Empty input comes from clients which predate access logging. On create
// the fallback is off; on update it is read from the locked site row.
func resolveAccessLogMode(value, fallback string) (string, error) {
	if value == "" {
		value = fallback
	}
	switch value {
	case "off", "brief", "detailed":
		return value, nil
	default:
		return "", fmt.Errorf("%w: access_log_mode must be off, brief or detailed", ErrBadInput)
	}
}

const siteSettings = "s.upstream_url,s.policy,s.enabled,s.insecure_skip_verify,s.upstream_host_mode,s.upstream_host,s.user_auth,s.password_auth,s.access_log_mode"
const siteColumns = "s.id,s.name,s.domain,s.public_url," + siteSettings

func scanSite(row interface{ Scan(...any) error }, withAliases, withSummary bool) (Site, error) {
	var v Site
	var aliases, ids, usernames []byte
	dest := []any{&v.ID, &v.Name, &v.Domain, &v.PublicURL, &v.UpstreamURL, &v.Policy, &v.Enabled, &v.InsecureSkipVerify, &v.UpstreamHostMode, &v.UpstreamHost, &v.UserAuth, &v.PasswordAuth, &v.AccessLogMode}
	if withAliases {
		dest = append(dest, &aliases)
	}
	if withSummary {
		dest = append(dest, &ids, &usernames, &v.ActivePasswordCount)
	}
	if err := row.Scan(dest...); err != nil {
		return Site{}, err
	}
	if withAliases {
		if err := json.Unmarshal(aliases, &v.Aliases); err != nil {
			return Site{}, err
		}
	}
	if withSummary {
		if err := json.Unmarshal(ids, &v.AllowedUserIDs); err != nil {
			return Site{}, err
		}
		if err := json.Unmarshal(usernames, &v.AllowedUsernames); err != nil {
			return Site{}, err
		}
	}
	return v, nil
}

func (s *Store) Sites(ctx context.Context) ([]Site, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+siteColumns+`,
		COALESCE(o.aliases,'[]'::json), COALESCE(g.ids,'[]'::json), COALESCE(g.names,'[]'::json), COALESCE(p.active,0)
		FROM sites s
		LEFT JOIN (SELECT site_id,json_agg(origin ORDER BY position) AS aliases
			FROM site_origins WHERE position>0 GROUP BY site_id) o ON o.site_id=s.id
		LEFT JOIN (SELECT a.site_id,json_agg(u.id ORDER BY u.id) AS ids,json_agg(u.username ORDER BY u.id) AS names
			FROM site_grants a JOIN users u ON u.id=a.user_id GROUP BY a.site_id) g ON g.site_id=s.id
		LEFT JOIN (SELECT site_id,count(*) AS active FROM site_passwords
			WHERE enabled AND (expires_at IS NULL OR expires_at>now()) GROUP BY site_id) p ON p.site_id=s.id
		ORDER BY s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Site{}
	for rows.Next() {
		v, err := scanSite(rows, true, true)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) SiteByDomain(ctx context.Context, domain string) (Site, error) {
	return scanSite(s.DB.QueryRowContext(ctx, `SELECT s.id,s.name,o.domain,o.origin,`+siteSettings+`
		FROM site_origins o JOIN sites s ON s.id=o.site_id WHERE o.domain=$1 AND s.enabled`, strings.ToLower(strings.TrimSuffix(domain, "."))), false, false)
}

func (s *Store) SiteByID(ctx context.Context, id int64) (Site, error) {
	return scanSite(s.DB.QueryRowContext(ctx, `SELECT `+siteColumns+`,
		(SELECT COALESCE(json_agg(origin ORDER BY position),'[]'::json) FROM site_origins WHERE site_id=s.id AND position>0)
		FROM sites s WHERE id=$1 AND enabled`, id), true, false)
}

func (s *Store) SaveSite(ctx context.Context, v Site) (Site, error) {
	if v.Aliases == nil {
		v.Aliases = []string{}
	}
	return s.SaveSiteAPI(ctx, v, &v.UserAuth, &v.PasswordAuth)
}

// Older API clients omit these flags. Preserve stored settings on edit
// and use the original account-based authentication when creating a site.
func (s *Store) SaveSiteAPI(ctx context.Context, v Site, userAuth, passwordAuth *bool) (Site, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Site{}, err
	}
	defer tx.Rollback()
	oldUser, oldPassword := true, false
	oldAccessLogMode := "off"
	if v.ID != 0 {
		err = tx.QueryRowContext(ctx, "SELECT user_auth, password_auth, access_log_mode FROM sites WHERE id=$1 FOR UPDATE", v.ID).Scan(&oldUser, &oldPassword, &oldAccessLogMode)
		if err != nil {
			return Site{}, err
		}
		if v.Aliases == nil {
			var raw []byte
			err = tx.QueryRowContext(ctx, `SELECT COALESCE(json_agg(origin ORDER BY position),'[]'::json)
				FROM site_origins WHERE site_id=$1 AND position>0`, v.ID).Scan(&raw)
			if err != nil {
				return Site{}, err
			}
			if err = json.Unmarshal(raw, &v.Aliases); err != nil {
				return Site{}, err
			}
		}
	}
	v.UserAuth, v.PasswordAuth = oldUser, oldPassword
	if userAuth != nil {
		v.UserAuth = *userAuth
	}
	if passwordAuth != nil {
		v.PasswordAuth = *passwordAuth
	}
	if err := v.ValidateAuth(); err != nil {
		return Site{}, err
	}
	v.AccessLogMode, err = resolveAccessLogMode(v.AccessLogMode, oldAccessLogMode)
	if err != nil {
		return Site{}, err
	}
	args := []any{v.Name, v.Domain, v.PublicURL, v.UpstreamURL, v.Policy, v.Enabled, v.InsecureSkipVerify, v.UpstreamHostMode, v.UpstreamHost, v.UserAuth, v.PasswordAuth, v.AccessLogMode}
	query := "INSERT INTO sites(name,domain,public_url,upstream_url,policy,enabled,insecure_skip_verify,upstream_host_mode,upstream_host,user_auth,password_auth,access_log_mode) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id"
	if v.ID != 0 {
		query = "UPDATE sites SET name=$1,domain=$2,public_url=$3,upstream_url=$4,policy=$5,enabled=$6,insecure_skip_verify=$7,upstream_host_mode=$8,upstream_host=$9,user_auth=$10,password_auth=$11,access_log_mode=$12 WHERE id=$13 RETURNING id"
		args = append(args, v.ID)
		if !v.Enabled || (oldUser && !v.UserAuth) || (oldPassword && !v.PasswordAuth) {
			_, err = tx.ExecContext(ctx, `DELETE FROM site_sessions WHERE site_id=$1 AND
				(NOT $2::boolean OR (control_id IS NOT NULL AND NOT $3::boolean) OR
				(site_password_id IS NOT NULL AND NOT $4::boolean))`, v.ID, v.Enabled, v.UserAuth, v.PasswordAuth)
			if err != nil {
				return Site{}, err
			}
		}
	}
	if err = tx.QueryRowContext(ctx, query, args...).Scan(&v.ID); err != nil {
		return Site{}, err
	}
	if v.Aliases == nil {
		v.Aliases = []string{}
	}
	origins := append([]string{v.PublicURL}, v.Aliases...)
	domains := make([]string, 0, len(origins))
	for _, origin := range origins {
		u, err := url.Parse(origin)
		if err != nil {
			return Site{}, err
		}
		domains = append(domains, u.Hostname())
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM site_origins WHERE site_id=$1", v.ID); err != nil {
		return Site{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO site_origins(site_id,domain,origin,position)
		SELECT $1,o.domain,o.origin,o.n-1 FROM unnest($2::text[], $3::text[]) WITH ORDINALITY o(domain,origin,n)`,
		v.ID, domains, origins); err != nil {
		return Site{}, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM site_grants WHERE site_id=$1", v.ID); err != nil {
		return Site{}, err
	}
	if len(v.AllowedUserIDs) > 0 {
		_, err = tx.ExecContext(ctx, "INSERT INTO site_grants SELECT $1,unnest($2::bigint[])", v.ID, v.AllowedUserIDs)
		if err != nil {
			return Site{}, fmt.Errorf("store site grants: %w", err)
		}
	}
	return v, tx.Commit()
}

func (s *Store) DeleteSite(ctx context.Context, id int64) error {
	var deleted int64
	return s.DB.QueryRowContext(ctx, "DELETE FROM sites WHERE id=$1 RETURNING id", id).Scan(&deleted)
}

func (s *Store) CanAccess(ctx context.Context, siteID, userID int64) (bool, error) {
	var allowed bool
	err := s.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM sites s JOIN users u ON u.id=$2 AND u.enabled
        WHERE s.id=$1 AND s.enabled AND (s.policy='public' OR (s.user_auth AND (s.policy='authenticated'
        OR EXISTS(SELECT FROM site_grants g WHERE g.site_id=s.id AND g.user_id=u.id)))))`, siteID, userID).Scan(&allowed)
	return allowed, err
}
