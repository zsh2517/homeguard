package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"homelab-gateway/internal/audit"
)

type Site struct {
	Copy                   *SiteCopy        `json:"-"`
	ID                     int64            `json:"id"`
	IsControl              bool             `json:"is_control,omitempty"`
	Name                   string           `json:"name"`
	Domain                 string           `json:"domain"`
	PublicURL              string           `json:"public_url"`
	Aliases                []string         `json:"aliases"`
	UpstreamURL            string           `json:"upstream_url"`
	UpstreamHostMode       string           `json:"upstream_host_mode"`
	UpstreamHost           string           `json:"upstream_host"`
	Policy                 string           `json:"policy"`
	PathAllowlist          string           `json:"path_allowlist"`
	PathAllowlistSet       bool             `json:"-"`
	CachePolicy            *CachePolicy     `json:"cache_policy,omitempty"`
	AccessLogMode          string           `json:"access_log_mode"`
	RequestLogMode         string           `json:"request_log_mode"`
	SiteGroupID            int64            `json:"site_group_id"`
	SiteGroupSet           bool             `json:"-"`
	AllowedUserGroupIDs    []int64          `json:"allowed_user_group_ids"`
	UserAuth               bool             `json:"user_auth"`
	PasswordAuth           bool             `json:"password_auth"`
	Enabled                bool             `json:"enabled"`
	InsecureSkipVerify     bool             `json:"insecure_skip_verify"`
	AllowedUserIDs         []int64          `json:"allowed_user_ids"`
	NodeIDs                []int64          `json:"node_ids"`
	AllowedUsernames       []string         `json:"allowed_usernames"`
	ActivePasswordCount    int              `json:"active_password_count"`
	IdentityHeaders        *IdentityHeaders `json:"identity_headers,omitempty"`
	IdentityHeaderKey      string           `json:"-"`
	ClearIdentityHeaderKey bool             `json:"-"`
	ShowSiteNameOnError    bool             `json:"-"`
	identityKeyCipher      []byte
	compiledPaths          *pathAllowlist
	private                privateAccess
}

// Inactive login preferences are only loaded for administration, never for
// routing or node snapshots. The effective flags stay on Site itself.
type privateAccess struct {
	policy         string
	user, password bool
}

// PrivateAccess supplies the editor's private controls even for a public site.
// Old public rows with no login preferences start with a restricted allowlist.
func (v Site) PrivateAccess() (policy string, user, password bool) {
	if v.IsControl {
		return "public", false, false
	}
	if v.Policy != "public" {
		return v.Policy, v.UserAuth, v.PasswordAuth
	}
	if !v.private.user && !v.private.password {
		return "allowlist", true, false
	}
	return v.private.policy, v.private.user, v.private.password
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// HostWithoutPort removes the port from an HTTP authority while preserving IPv6 brackets.
func HostWithoutPort(authority string) string {
	if _, port, err := net.SplitHostPort(authority); err == nil {
		return strings.TrimSuffix(authority, ":"+port)
	}
	return authority
}

// ValidHTTPAuthority accepts a DNS name or IP address with an optional port.
func ValidHTTPAuthority(value string) bool {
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
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !validHost(u) || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return "", "", errors.New("site address must be an HTTP or HTTPS origin such as https://nas.example.net")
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

// AliasError identifies an invalid additional origin without changing API text.
type AliasError struct {
	Position int
	Err      error
}

func (e *AliasError) Error() string { return e.Err.Error() }
func (e *AliasError) Unwrap() error { return e.Err }

func (v *Site) normalizeOrigins(controlDomain string) error {
	var err error
	v.Domain, v.PublicURL, err = normalizeOrigin(v.PublicURL, controlDomain)
	if err != nil {
		return err
	}
	if v.Aliases != nil {
		seenDomains := map[string]bool{v.Domain: true}
		aliases := make([]string, 0, len(v.Aliases))
		for i, raw := range v.Aliases {
			domain, origin, err := normalizeOrigin(raw, controlDomain)
			if err != nil {
				return &AliasError{i + 1, err}
			}
			if seenDomains[domain] {
				return &AliasError{i + 1, fmt.Errorf("duplicate site hostname %q", domain)}
			}
			seenDomains[domain] = true
			aliases = append(aliases, origin)
		}
		v.Aliases = aliases
	}
	return nil
}

func (v *Site) Normalize(controlDomain string) error {
	v.Name = strings.TrimSpace(v.Name)
	if v.Name == "" || len(v.Name) > 160 {
		return errors.New("site name must contain 1 to 160 bytes")
	}
	if err := v.normalizeOrigins(controlDomain); err != nil {
		return err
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
	case "upstream", "upstream_no_port", "request", "request_no_port":
		v.UpstreamHost = ""
	case "custom":
		if !ValidHTTPAuthority(v.UpstreamHost) {
			return errors.New("upstream_host must be a hostname or IP with an optional port")
		}
	default:
		return errors.New("upstream_host_mode must be upstream, upstream_no_port, request, request_no_port or custom")
	}
	if v.Policy == "" {
		v.Policy = "allowlist"
	}
	if v.Policy != "allowlist" && v.Policy != "authenticated" && v.Policy != "public" {
		return errors.New("unknown access policy")
	}
	if err := v.normalizePathAllowlist(); err != nil {
		return err
	}
	if err := v.PrepareCachePolicy(); err != nil {
		return err
	}
	if _, err := resolveAccessLogMode(v.AccessLogMode, "off"); err != nil {
		return err
	}
	if err := validateRequestLogMode(v.RequestLogMode); err != nil {
		return err
	}
	if v.SiteGroupID < 0 {
		return errors.New("site_group_id cannot be negative")
	}
	seen := map[int64]bool{}
	for _, id := range v.AllowedUserIDs {
		if id < 1 || seen[id] {
			return errors.New("allowed_user_ids must contain unique positive IDs")
		}
		seen[id] = true
	}
	return nil
}

func (v *Site) normalizePathAllowlist() error {
	rules, err := NormalizePathAllowlist(v.PathAllowlist)
	if err != nil {
		return err
	}
	v.PathAllowlist = rules
	v.compiledPaths = nil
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

func validateRequestLogMode(mode string) error {
	switch mode {
	case "", "off", "basic", "detailed":
		return nil
	default:
		return fmt.Errorf("%w: request_log_mode must be off, basic or detailed", ErrBadInput)
	}
}

const siteSettings = `s.upstream_url,s.policy,s.enabled,s.insecure_skip_verify,s.upstream_host_mode,s.upstream_host,
	s.user_auth,s.password_auth,s.access_log_mode,s.identity_headers,s.identity_key_cipher,
	COALESCE((SELECT show_site_name_on_error FROM system_misc WHERE singleton),false),
	s.request_log_mode,s.path_allowlist,s.cache_policy,s.is_control,COALESCE(sg.id,0),COALESCE(sg.policy,''),COALESCE(sg.user_auth,false),COALESCE(sg.password_auth,false)`
const siteGroupJoin = ` LEFT JOIN site_groups sg ON sg.id=s.site_group_id AND sg.deleted_at IS NULL `
const siteUserGroupIDsSQL = `(SELECT COALESCE(json_agg(user_group_id ORDER BY user_group_id),'[]') FROM site_user_groups WHERE site_id=s.id)`
const siteColumns = "s.id,s.name,s.domain,s.public_url," + siteSettings

// Version 25 may have public sites created via the API with either login
// flag set. Preserve those choices without inferring any archived grants.
const privateColumns = `COALESCE(s.private_policy, 'allowlist'),
	COALESCE(s.private_user_auth, s.user_auth), COALESCE(s.private_password_auth, s.password_auth)`

func scanSite(row interface{ Scan(...any) error }, withAliases, withSummary bool) (Site, error) {
	var v Site
	var group SiteGroup
	var aliases, ids, usernames, identityHeaders, nodeIDs, userGroups, cachePolicy []byte
	dest := []any{&v.ID, &v.Name, &v.Domain, &v.PublicURL, &v.UpstreamURL, &v.Policy, &v.Enabled, &v.InsecureSkipVerify, &v.UpstreamHostMode, &v.UpstreamHost, &v.UserAuth, &v.PasswordAuth, &v.AccessLogMode, &identityHeaders, &v.identityKeyCipher, &v.ShowSiteNameOnError}
	dest = append(dest, &v.RequestLogMode, &v.PathAllowlist, &cachePolicy, &v.IsControl, &group.ID, &group.Policy, &group.UserAuth, &group.PasswordAuth)
	if withAliases {
		dest = append(dest, &aliases)
	}
	if withSummary {
		dest = append(dest, &ids, &usernames, &v.ActivePasswordCount, &nodeIDs,
			&v.private.policy, &v.private.user, &v.private.password, &userGroups)
	}
	if err := row.Scan(dest...); err != nil {
		return Site{}, err
	}
	if !v.IsControl {
		if err := json.Unmarshal(cachePolicy, &v.CachePolicy); err != nil {
			return Site{}, err
		}
	}
	v.SiteGroupID = group.ID
	if !withSummary {
		// Data plane and OIDC consumers get only the combined access policy.
		v.Policy, v.UserAuth, v.PasswordAuth = v.EffectiveAccess(group)
	} else {
		v.SiteGroupSet = true
		v.PathAllowlistSet = true
		if err := json.Unmarshal(userGroups, &v.AllowedUserGroupIDs); err != nil {
			return Site{}, err
		}
	}
	var err error
	if v.IdentityHeaders, err = readIdentityHeaders(identityHeaders, len(v.identityKeyCipher) != 0); err != nil {
		return Site{}, err
	}
	if withAliases {
		if err := json.Unmarshal(aliases, &v.Aliases); err != nil {
			return Site{}, err
		}
	}
	if withSummary {
		if err := json.Unmarshal(nodeIDs, &v.NodeIDs); err != nil {
			return Site{}, err
		}
		if err := json.Unmarshal(ids, &v.AllowedUserIDs); err != nil {
			return Site{}, err
		}
		if err := json.Unmarshal(usernames, &v.AllowedUsernames); err != nil {
			return Site{}, err
		}
	}
	return v, nil
}

const managedSites = `SELECT ` + siteColumns + `,
		COALESCE(o.aliases,'[]'::json), COALESCE(g.ids,'[]'::json), COALESCE(g.names,'[]'::json), COALESCE(p.active,0), ` + siteNodeIDs + `, ` + privateColumns + `, ` + siteUserGroupIDsSQL + `
		FROM sites s ` + siteGroupJoin + `
		LEFT JOIN (SELECT site_id,json_agg(origin ORDER BY position) AS aliases
			FROM site_origins WHERE deleted_at IS NULL AND position>0 GROUP BY site_id) o ON o.site_id=s.id
		LEFT JOIN (SELECT a.site_id,json_agg(u.id ORDER BY u.id) AS ids,json_agg(u.username ORDER BY u.id) AS names
			FROM site_grants a JOIN users u ON u.id=a.user_id WHERE a.deleted_at IS NULL AND u.deleted_at IS NULL GROUP BY a.site_id) g ON g.site_id=s.id
		LEFT JOIN (SELECT site_id,count(*) AS active FROM site_passwords
			WHERE deleted_at IS NULL AND enabled AND (expires_at IS NULL OR expires_at>now()) GROUP BY site_id) p ON p.site_id=s.id
		WHERE s.deleted_at IS NULL`

// SiteForEdit includes disabled sites, inactive access choices and the full
// grant list. Keep SiteByID restricted to enabled sites for authentication.
func (s *Store) SiteForEdit(ctx context.Context, id int64) (Site, error) {
	return scanSite(s.DB.QueryRowContext(ctx, managedSites+" AND s.id=$1", id), true, true)
}

func (s *Store) Sites(ctx context.Context) ([]Site, error) {
	rows, err := s.DB.QueryContext(ctx, managedSites+" ORDER BY s.is_control DESC,s.id")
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
		FROM site_origins o JOIN sites s ON s.id=o.site_id `+siteGroupJoin+`WHERE o.domain=$1 AND o.deleted_at IS NULL AND s.deleted_at IS NULL AND s.enabled`, strings.ToLower(strings.TrimSuffix(domain, "."))), false, false)
}

func (s *Store) SiteByID(ctx context.Context, id int64) (Site, error) {
	return scanSite(s.DB.QueryRowContext(ctx, `SELECT `+siteColumns+`,
		(SELECT COALESCE(json_agg(origin ORDER BY position),'[]'::json) FROM site_origins WHERE site_id=s.id AND deleted_at IS NULL AND position>0)
		FROM sites s `+siteGroupJoin+`WHERE s.id=$1 AND s.deleted_at IS NULL AND s.enabled AND NOT s.is_control`, id), true, false)
}

func (s *Store) SaveSite(ctx context.Context, v Site) (Site, error) {
	return s.SaveSiteAPI(ctx, v, &v.UserAuth, &v.PasswordAuth)
}

// The locked row, not stale hidden controls, owns inactive preferences.
// Switching back to private restores omitted flags for legacy API callers.
func (v *Site) resolveAccess(old Site, userAuth, passwordAuth *bool) {
	policy, user, password := old.PrivateAccess()
	v.UserAuth, v.PasswordAuth = user, password
	if userAuth != nil {
		v.UserAuth = *userAuth
	}
	if passwordAuth != nil {
		v.PasswordAuth = *passwordAuth
	}
	v.private = privateAccess{}
	if v.Policy == "public" {
		if v.ID == 0 && (v.UserAuth || v.PasswordAuth) {
			user, password = v.UserAuth, v.PasswordAuth
		}
		v.private = privateAccess{policy, user, password}
		v.UserAuth, v.PasswordAuth = false, false
	} else if v.ID != 0 && !v.UserAuth {
		// Password-only mode has no active account scope.
		v.Policy = policy
	}
}

// Older API clients omit these flags. Preserve stored settings on edit
// and use the original account-based authentication when creating a site.
func (s *Store) SaveSiteAPI(ctx context.Context, v Site, userAuth, passwordAuth *bool) (Site, error) {
	if v.IsControl {
		return Site{}, fmt.Errorf("%w: 请通过控制面入口设置修改内置站点", ErrBadInput)
	}
	if err := v.normalizePathAllowlist(); err != nil {
		return Site{}, fmt.Errorf("%w: %w", ErrBadInput, err)
	}
	if err := v.PrepareCachePolicy(); err != nil {
		return Site{}, fmt.Errorf("%w: %w", ErrBadInput, err)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Site{}, err
	}
	defer tx.Rollback()
	if err = lockMemberships(ctx, tx); err != nil {
		return Site{}, err
	}
	old := Site{Policy: "allowlist", UserAuth: true, AccessLogMode: "off", RequestLogMode: "basic", CachePolicy: &CachePolicy{Mode: "no_store"}}
	copyKey := v.Copy != nil && v.Copy.IdentityKey && v.IdentityHeaderKey == "" && !v.ClearIdentityHeaderKey
	if v.Copy != nil {
		if err = v.prepareCopy(ctx, tx, &old, copyKey); err != nil {
			return Site{}, err
		}
	}
	if v.ID != 0 {
		var rawCache []byte
		err = tx.QueryRowContext(ctx, `SELECT s.policy,s.user_auth,s.password_auth,s.access_log_mode,s.request_log_mode,s.path_allowlist,s.cache_policy,COALESCE(s.site_group_id,0),`+privateColumns+`
			FROM sites s WHERE s.id=$1 AND s.deleted_at IS NULL AND NOT s.is_control FOR UPDATE`, v.ID).Scan(
			&old.Policy, &old.UserAuth, &old.PasswordAuth, &old.AccessLogMode, &old.RequestLogMode, &old.PathAllowlist, &rawCache, &old.SiteGroupID, &old.private.policy, &old.private.user, &old.private.password)
		if err != nil {
			return Site{}, err
		}
		if err = json.Unmarshal(rawCache, old.CachePolicy); err != nil {
			return Site{}, err
		}
		if v.Aliases == nil {
			var raw []byte
			err = tx.QueryRowContext(ctx, `SELECT COALESCE(json_agg(origin ORDER BY position),'[]'::json)
				FROM site_origins WHERE site_id=$1 AND deleted_at IS NULL AND position>0`, v.ID).Scan(&raw)
			if err != nil {
				return Site{}, err
			}
			if err = json.Unmarshal(raw, &v.Aliases); err != nil {
				return Site{}, err
			}
		}
		if err = validateSiteHTTPSChanges(ctx, tx, v); err != nil {
			return Site{}, err
		}
	}
	v.resolveAccess(old, userAuth, passwordAuth)
	// Older clients omit the field. Only an explicit empty value clears rules.
	if !v.PathAllowlistSet && v.PathAllowlist == "" {
		v.PathAllowlist = old.PathAllowlist
	}
	v.PathAllowlistSet = true
	if v.CachePolicy == nil {
		v.CachePolicy = old.CachePolicy
	}
	if !v.SiteGroupSet && v.SiteGroupID == 0 {
		v.SiteGroupID = old.SiteGroupID
	}
	if v.SiteGroupID != 0 {
		var live bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM site_groups WHERE id=$1 AND deleted_at IS NULL FOR SHARE)", v.SiteGroupID).Scan(&live); err != nil {
			return Site{}, err
		}
		if !live {
			return Site{}, fmt.Errorf("%w: 网站组不存在或已删除", ErrBadInput)
		}
	}
	v.SiteGroupSet = true
	if v.RequestLogMode == "" {
		v.RequestLogMode = old.RequestLogMode
	}
	if err = validateRequestLogMode(v.RequestLogMode); err != nil {
		return Site{}, err
	}
	if err := v.ValidateAuth(); err != nil {
		return Site{}, err
	}
	v.AccessLogMode, err = resolveAccessLogMode(v.AccessLogMode, old.AccessLogMode)
	if err != nil {
		return Site{}, err
	}
	// On update only an explicit list in active allowlist mode can replace
	// grants. New API sites can also seed a list before enabling it.
	replaceGrants := v.AllowedUserIDs != nil && (v.ID == 0 || (v.Policy == "allowlist" && v.UserAuth))
	replaceGroups := v.AllowedUserGroupIDs != nil && (v.ID == 0 || (v.Policy == "allowlist" && v.UserAuth))
	if !replaceGrants && v.ID == 0 {
		v.AllowedUserIDs = []int64{}
	} else if !replaceGrants {
		var ids []byte
		err = tx.QueryRowContext(ctx, `SELECT COALESCE(json_agg(g.user_id ORDER BY g.user_id),'[]'::json)
			FROM site_grants g JOIN users u ON g.user_id=u.id
			WHERE g.site_id=$1 AND g.deleted_at IS NULL AND u.deleted_at IS NULL`, v.ID).Scan(&ids)
		if err != nil {
			return Site{}, err
		}
		if err = json.Unmarshal(ids, &v.AllowedUserIDs); err != nil {
			return Site{}, err
		}
	}
	// Lock active accounts before grant or session changes so deletion cannot race a new binding.
	if replaceGrants && len(v.AllowedUserIDs) > 0 {
		var liveCount int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT id FROM users
			WHERE id=ANY($1::bigint[]) AND deleted_at IS NULL ORDER BY id FOR SHARE) AS live`, v.AllowedUserIDs).Scan(&liveCount)
		if err != nil {
			return Site{}, err
		}
		if liveCount != len(v.AllowedUserIDs) {
			return Site{}, fmt.Errorf("%w: 授权用户不存在或已删除", ErrBadInput)
		}
	}
	args := []any{v.Name, v.Domain, v.PublicURL, v.UpstreamURL, v.Policy, v.Enabled, v.InsecureSkipVerify, v.UpstreamHostMode, v.UpstreamHost, v.UserAuth, v.PasswordAuth, v.AccessLogMode}
	if v.Policy == "public" {
		args = append(args, v.private.policy, v.private.user, v.private.password)
	} else {
		args = append(args, nil, nil, nil)
	}
	cachePolicy, err := json.Marshal(v.CachePolicy)
	if err != nil {
		return Site{}, err
	}
	args = append(args, v.SiteGroupID, v.RequestLogMode, v.PathAllowlist, string(cachePolicy))
	query := `INSERT INTO sites(name,domain,public_url,upstream_url,policy,enabled,insecure_skip_verify,upstream_host_mode,upstream_host,user_auth,password_auth,access_log_mode,
		private_policy,private_user_auth,private_password_auth,site_group_id,request_log_mode,path_allowlist,cache_policy) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,NULLIF($16::bigint,0),$17,$18,$19)`
	if v.ID != 0 {
		query = `UPDATE sites SET name=$1,domain=$2,public_url=$3,upstream_url=$4,policy=$5,enabled=$6,insecure_skip_verify=$7,upstream_host_mode=$8,upstream_host=$9,
			user_auth=$10,password_auth=$11,access_log_mode=$12,private_policy=$13,private_user_auth=$14,private_password_auth=$15,site_group_id=NULLIF($16::bigint,0),request_log_mode=$17,path_allowlist=$18,cache_policy=$19 WHERE id=$20`
		args = append(args, v.ID)
	}
	var storedHeaders []byte
	if err = tx.QueryRowContext(ctx, query+" RETURNING id,identity_headers,identity_key_cipher", args...).Scan(&v.ID, &storedHeaders, &v.identityKeyCipher); err != nil {
		return Site{}, err
	}
	if old.SiteGroupID != v.SiteGroupID || !v.Enabled || v.Policy == "public" || (old.UserAuth && !v.UserAuth) || (old.PasswordAuth && !v.PasswordAuth) {
		if err = pruneInactiveMethods(ctx, tx, []int64{v.ID}); err != nil {
			return Site{}, err
		}
	}
	if replaceGroups {
		if err = grantsBySite.replace(ctx, tx, v.ID, v.AllowedUserGroupIDs); err != nil {
			return Site{}, err
		}
	} else {
		var groups []byte
		if err = tx.QueryRowContext(ctx, "SELECT "+siteUserGroupIDsSQL+" FROM sites s WHERE s.id=$1", v.ID).Scan(&groups); err != nil {
			return Site{}, err
		}
		if err = json.Unmarshal(groups, &v.AllowedUserGroupIDs); err != nil {
			return Site{}, err
		}
	}
	if v.NodeIDs != nil {
		if err = setSiteNodes(ctx, tx, v.ID, v.NodeIDs); err != nil {
			return Site{}, err
		}
	}
	var nodeIDs []byte
	if err = tx.QueryRowContext(ctx, "SELECT "+siteNodeIDs+" FROM sites s WHERE s.id=$1", v.ID).Scan(&nodeIDs); err != nil {
		return Site{}, err
	}
	if err = json.Unmarshal(nodeIDs, &v.NodeIDs); err != nil {
		return Site{}, err
	}
	identityConfigured := v.IdentityHeaders != nil || v.IdentityHeaderKey != "" || v.ClearIdentityHeaderKey
	keyChanged := v.IdentityHeaderKey != "" || v.ClearIdentityHeaderKey
	if err = v.saveIdentityHeaders(ctx, tx, storedHeaders); err != nil {
		return Site{}, err
	}
	if v.Copy != nil && len(v.Copy.PasswordIDs) != 0 {
		if err = v.copyPasswords(ctx, tx); err != nil {
			return Site{}, err
		}
	}
	if err = v.saveOrigins(ctx, tx); err != nil {
		return Site{}, err
	}
	if replaceGrants {
		if _, err = tx.ExecContext(ctx, `UPDATE site_grants g SET deleted_at=now() WHERE g.site_id=$1 AND g.deleted_at IS NULL
			AND NOT EXISTS (SELECT FROM unnest($2::bigint[]) wanted(id) WHERE wanted.id=g.user_id)`, v.ID, v.AllowedUserIDs); err != nil {
			return Site{}, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO site_grants(site_id,user_id)
			SELECT $1, wanted.id FROM unnest($2::bigint[]) wanted(id)
			ON CONFLICT (site_id,user_id) WHERE deleted_at IS NULL DO NOTHING`, v.ID, v.AllowedUserIDs); err != nil {
			return Site{}, err
		}
	}
	summary := fmt.Sprintf("enabled=%t policy=%s user_auth=%t password_auth=%t allowed_user_ids=%v upstream_host_mode=%s access_log_mode=%s",
		v.Enabled, v.Policy, v.UserAuth, v.PasswordAuth, v.AllowedUserIDs, v.UpstreamHostMode, v.AccessLogMode)
	if identityConfigured {
		summary += fmt.Sprintf(" identity_headers=%t identity_key_set=%t identity_key_changed=%t",
			v.IdentityHeaders.Enabled, v.IdentityHeaders.HasKey, keyChanged)
	}
	summary += fmt.Sprintf(" node_ids=%v site_group_id=%d allowed_user_group_ids=%v request_log_mode=%s", v.NodeIDs, v.SiteGroupID, v.AllowedUserGroupIDs, v.RequestLogMode)
	if old.PathAllowlist != v.PathAllowlist {
		count := 0
		if v.PathAllowlist != "" {
			count = strings.Count(v.PathAllowlist, "\n") + 1
		}
		summary += fmt.Sprintf(" path_allowlist_changed=true path_allowlist_count=%d", count)
	}
	// Compare only persisted fields. Compiled regexps are local to each node.
	previousCache, err := json.Marshal(old.CachePolicy)
	if err != nil {
		return Site{}, err
	}
	if !bytes.Equal(previousCache, cachePolicy) {
		summary += fmt.Sprintf(" cache_policy_changed=true cache_mode=%s cache_rule_count=%d", v.CachePolicy.Mode, len(v.CachePolicy.Rules))
	}
	if v.Copy != nil {
		summary += fmt.Sprintf(" copied_from=%d copied_passwords=%d copied_identity_key=%t", v.Copy.SourceID, len(v.Copy.PasswordIDs), copyKey)
		v.Copy = nil
	}
	audit.ManagementSettings(ctx, summary)
	return v, audit.CommitManagement(ctx, tx, v.ID, v.ID, v.Name)
}

func (v *Site) saveOrigins(ctx context.Context, tx *sql.Tx) error {
	if v.Aliases == nil {
		v.Aliases = []string{}
	}
	origins := append([]string{v.PublicURL}, v.Aliases...)
	domains := make([]string, 0, len(origins))
	for _, origin := range origins {
		u, err := url.Parse(origin)
		if err != nil {
			return err
		}
		domains = append(domains, u.Hostname())
	}
	// Archive only changed entries. Editing an unrelated setting preserves
	// the original rows, including their IDs and active uniqueness leases.
	const suppliedOrigins = "unnest($2::text[], $3::text[]) WITH ORDINALITY o(domain,origin,n)"
	if _, err := tx.ExecContext(ctx, `UPDATE site_origins active SET deleted_at=now()
		WHERE active.site_id=$1 AND active.deleted_at IS NULL AND NOT EXISTS (
			SELECT FROM `+suppliedOrigins+` WHERE (o.domain,o.origin,o.n-1)=(active.domain,active.origin,active.position))`,
		v.ID, domains, origins); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO site_origins(site_id,domain,origin,position)
		SELECT $1,o.domain,o.origin,o.n-1 FROM `+suppliedOrigins+` WHERE NOT EXISTS (
			SELECT FROM site_origins active WHERE active.site_id=$1 AND active.domain=o.domain AND active.deleted_at IS NULL)`,
		v.ID, domains, origins)
	return err
}

func (s *Store) DeleteSite(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = lockMemberships(ctx, tx); err != nil {
		return err
	}
	var name string
	if err = tx.QueryRowContext(ctx, "UPDATE sites SET deleted_at=now(),enabled=false WHERE id=$1 AND deleted_at IS NULL AND NOT is_control RETURNING name", id).Scan(&name); err != nil {
		return err
	}
	for _, query := range []string{
		"DELETE FROM site_https WHERE site_id=$1",
		"UPDATE site_gateway_nodes SET deleted_at=now() WHERE site_id=$1 AND deleted_at IS NULL",
		"UPDATE site_origins SET deleted_at=now() WHERE site_id=$1 AND deleted_at IS NULL",
		"UPDATE site_grants SET deleted_at=now() WHERE site_id=$1 AND deleted_at IS NULL",
		"DELETE FROM site_user_groups WHERE site_id=$1",
		"UPDATE site_passwords SET deleted_at=now(),enabled=false WHERE site_id=$1 AND deleted_at IS NULL",
		"DELETE FROM site_sessions WHERE site_id=$1",
		"DELETE FROM oidc_requests WHERE site_id=$1",
	} {
		if _, err = tx.ExecContext(ctx, query, id); err != nil {
			return err
		}
	}
	return audit.CommitManagement(ctx, tx, id, id, name)
}

func (s *Store) CanAccess(ctx context.Context, siteID, userID int64) (bool, error) {
	var allowed bool
	err := s.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM sites s JOIN users u ON u.id=$2 AND u.deleted_at IS NULL AND u.enabled
        `+siteGroupJoin+` WHERE s.id=$1 AND s.deleted_at IS NULL AND s.enabled AND NOT s.is_control AND
        (s.policy='public' OR sg.policy='public' OR site_account_allowed(s.id,u.id)))`, siteID, userID).Scan(&allowed)
	return allowed, err
}
