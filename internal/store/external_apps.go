package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"homelab-gateway/internal/audit"
)

type ExternalApp struct {
	ID                                                       int64
	ClientID, Name, ClientType, SubjectSource, ConsentPolicy string
	SecretHash                                               string `json:"-"`
	RedirectURIs, PostLogoutRedirectURIs                     []string
	InitiateLoginURI                                         string
	AllUsers, Enabled                                        bool
	AllowedUserIDs                                           []int64
}

func externalRandom() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

const externalColumns = `a.id,a.client_id,a.name,a.client_type,a.subject_source,a.consent_policy,
a.secret_hash,to_json(a.redirect_uris),to_json(a.post_logout_redirect_uris),a.initiate_login_uri,a.all_users,a.enabled,
COALESCE((SELECT json_agg(au.user_id ORDER BY au.user_id) FROM external_app_users au JOIN users u ON u.id=au.user_id
WHERE au.client_id=a.client_id AND au.deleted_at IS NULL AND u.deleted_at IS NULL),'[]')`

func scanExternalApp(row interface{ Scan(...any) error }) (ExternalApp, error) {
	var a ExternalApp
	var redirects, logout, users []byte
	err := row.Scan(&a.ID, &a.ClientID, &a.Name, &a.ClientType, &a.SubjectSource, &a.ConsentPolicy, &a.SecretHash, &redirects, &logout, &a.InitiateLoginURI, &a.AllUsers, &a.Enabled, &users)
	if err == nil {
		err = json.Unmarshal(redirects, &a.RedirectURIs)
	}
	if err == nil {
		err = json.Unmarshal(logout, &a.PostLogoutRedirectURIs)
	}
	if err == nil {
		err = json.Unmarshal(users, &a.AllowedUserIDs)
	}
	return a, err
}

func (s *Store) ExternalApp(ctx context.Context, clientID string) (ExternalApp, error) {
	return scanExternalApp(s.DB.QueryRowContext(ctx, "SELECT "+externalColumns+" FROM external_apps a WHERE a.client_id=$1 AND a.deleted_at IS NULL", clientID))
}

func (s *Store) ExternalApps(ctx context.Context) ([]ExternalApp, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT "+externalColumns+" FROM external_apps a WHERE a.deleted_at IS NULL ORDER BY a.name,a.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var apps []ExternalApp
	for rows.Next() {
		app, err := scanExternalApp(rows)
		if err != nil {
			return nil, err
		}
		app.SecretHash = ""
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

func validateExternalURIs(uris []string) error {
	if len(uris) > 32 {
		return fmt.Errorf("%w：每组最多支持 32 个地址", ErrBadInput)
	}
	seen := map[string]bool{}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if len(raw) > 2048 || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
			strings.ContainsAny(raw, "#\\*") || strings.IndexFunc(raw, unicode.IsSpace) >= 0 || seen[raw] {
			return fmt.Errorf("%w：请填写互不重复、无通配符和片段的完整 HTTP(S) 回调地址", ErrBadInput)
		}
		if p := u.Port(); p != "" {
			port, err := strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 {
				return fmt.Errorf("%w：回调端口无效", ErrBadInput)
			}
		}
		seen[raw] = true
	}
	return nil
}

func (a *ExternalApp) validate() error {
	a.Name = strings.TrimSpace(a.Name)
	if a.Name == "" || len(a.Name) > 200 {
		return fmt.Errorf("%w：请输入有效的应用名称", ErrBadInput)
	}
	if !slices.Contains([]string{"confidential", "public"}, a.ClientType) || !slices.Contains([]string{"username", "id", "instance", "app"}, a.SubjectSource) || !slices.Contains([]string{"always", "first", "never"}, a.ConsentPolicy) {
		return fmt.Errorf("%w：客户端类型、用户标识或授权策略无效", ErrBadInput)
	}
	if len(a.RedirectURIs) == 0 {
		return fmt.Errorf("%w：至少填写一个登录回调地址", ErrBadInput)
	}
	if err := validateExternalURIs(a.RedirectURIs); err != nil {
		return err
	}
	if a.PostLogoutRedirectURIs == nil {
		a.PostLogoutRedirectURIs = []string{}
	}
	if a.InitiateLoginURI != "" {
		if err := validateExternalURIs([]string{a.InitiateLoginURI}); err != nil {
			return fmt.Errorf("%w：登录发起地址无效", ErrBadInput)
		}
	}
	if a.AllUsers {
		a.AllowedUserIDs = nil
	}
	slices.Sort(a.AllowedUserIDs)
	a.AllowedUserIDs = slices.Compact(a.AllowedUserIDs)
	return validateExternalURIs(a.PostLogoutRedirectURIs)
}

// Store only password hashes. The administrator receives a confidential secret once.
func (s *Store) CreateExternalApp(ctx context.Context, a ExternalApp) (ExternalApp, string, error) {
	if err := a.validate(); err != nil {
		return ExternalApp{}, "", err
	}
	var secret string
	if a.ClientType == "confidential" {
		secret = externalRandom()
		hash, err := HashPassword(secret)
		if err != nil {
			return ExternalApp{}, "", err
		}
		a.SecretHash = hash
	}
	a.ClientID = "ext_" + externalRandom()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return ExternalApp{}, "", err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `INSERT INTO external_apps (client_id,name,client_type,subject_source,consent_policy,redirect_uris,post_logout_redirect_uris,all_users,enabled,secret_hash,initiate_login_uri)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`, a.ClientID, a.Name, a.ClientType, a.SubjectSource, a.ConsentPolicy, a.RedirectURIs, a.PostLogoutRedirectURIs, a.AllUsers, a.Enabled, a.SecretHash, a.InitiateLoginURI).Scan(&a.ID)
	if err == nil {
		err = setExternalUsers(ctx, tx, a)
	}
	if err == nil {
		err = audit.CommitManagement(ctx, tx, a.ID, 0, a.Name)
	}
	if err != nil {
		return ExternalApp{}, "", err
	}
	a.SecretHash = ""
	return a, secret, nil
}

func setExternalUsers(ctx context.Context, tx *sql.Tx, a ExternalApp) error {
	audit.ManagementSettings(ctx, fmt.Sprintf("client_type=%s subject_source=%s consent_policy=%s enabled=%t all_users=%t selected_users=%d", a.ClientType, a.SubjectSource, a.ConsentPolicy, a.Enabled, a.AllUsers, len(a.AllowedUserIDs)))
	if a.AllUsers {
		// Access is determined by all_users. Keep the previous selection for
		// the editor without applying changes from hidden fields.
		return nil
	}
	ids := a.AllowedUserIDs
	if ids == nil {
		ids = []int64{}
	}
	_, err := tx.ExecContext(ctx, `UPDATE external_app_users SET deleted_at=now()
		WHERE client_id=$1 AND deleted_at IS NULL AND NOT (user_id=ANY($2::bigint[]))`, a.ClientID, ids)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO external_app_users(client_id,user_id)
		SELECT $1,id FROM users WHERE deleted_at IS NULL AND id=ANY($2::bigint[])
		ON CONFLICT (client_id,user_id) DO UPDATE SET deleted_at=NULL`, a.ClientID, ids)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && int64(len(ids)) != n {
		return fmt.Errorf("%w：选择的账户已不存在", ErrBadInput)
	}
	return err
}

func (s *Store) UpdateExternalApp(ctx context.Context, a ExternalApp) error {
	if err := a.validate(); err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `UPDATE external_apps SET name=$2,consent_policy=$3,redirect_uris=$4,post_logout_redirect_uris=$5,
		all_users=$6,enabled=$7,initiate_login_uri=$10 WHERE client_id=$1 AND deleted_at IS NULL AND client_type=$8 AND subject_source=$9 RETURNING id`,
		a.ClientID, a.Name, a.ConsentPolicy, a.RedirectURIs, a.PostLogoutRedirectURIs, a.AllUsers, a.Enabled, a.ClientType, a.SubjectSource, a.InitiateLoginURI).Scan(&a.ID)
	if err != nil {
		return err
	}
	if err = setExternalUsers(ctx, tx, a); err != nil {
		return err
	}
	if err = expireExternalAccess(ctx, tx, a.ClientID); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, a.ID, 0, a.Name)
}

// Expiry is permanent for existing grants, even if the user is later re-added.
func expireExternalAccess(ctx context.Context, tx *sql.Tx, id string) error {
	const eligible = `a.deleted_at IS NULL AND a.enabled AND (a.all_users OR EXISTS
		(SELECT 1 FROM external_app_users au WHERE au.client_id=a.client_id AND au.user_id=`
	_, err := tx.ExecContext(ctx, `UPDATE oidc_grants g SET expires_at=now(),consumed=true FROM external_apps a,control_sessions cs
		WHERE a.client_id=$1 AND g.payload->>'client_id'=a.client_id AND cs.id=g.control_id AND g.expires_at>now()
		AND NOT (`+eligible+`cs.user_id AND au.deleted_at IS NULL)))`, id)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE external_consents c SET deleted_at=now() FROM external_apps a
		WHERE a.client_id=$1 AND c.client_id=a.client_id AND c.deleted_at IS NULL
		AND NOT (`+eligible+`c.user_id AND au.deleted_at IS NULL)))`, id)
	return err
}

func (s *Store) DeleteExternalApp(ctx context.Context, clientID string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	var name string
	err = tx.QueryRowContext(ctx, "UPDATE external_apps SET enabled=false,deleted_at=now() WHERE client_id=$1 AND deleted_at IS NULL RETURNING id,name", clientID).Scan(&id, &name)
	if err != nil {
		return err
	}
	if err = expireExternalAccess(ctx, tx, clientID); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, 0, name)
}

func (s *Store) RotateExternalAppSecret(ctx context.Context, clientID string) (string, error) {
	secret := externalRandom()
	hash, err := HashPassword(secret)
	if err != nil {
		return "", err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var id int64
	var name string
	err = tx.QueryRowContext(ctx, "UPDATE external_apps SET secret_hash=$2 WHERE client_id=$1 AND client_type='confidential' AND deleted_at IS NULL RETURNING id,name", clientID, hash).Scan(&id, &name)
	if err == nil {
		err = audit.CommitManagement(ctx, tx, id, 0, name)
	}
	if err != nil {
		return "", err
	}
	return secret, nil
}

const externalEligibility = ` FROM external_apps a JOIN users u ON u.id=$2
	WHERE a.client_id=$1 AND ` + externalEligibleUser

const externalEligibleUser = `a.deleted_at IS NULL AND a.enabled AND u.enabled AND u.deleted_at IS NULL
	AND (a.all_users OR EXISTS(SELECT 1 FROM external_app_users au WHERE au.client_id=a.client_id AND au.user_id=u.id AND au.deleted_at IS NULL))
	AND (a.subject_source<>'username' OR NOT EXISTS(SELECT 1 FROM external_subjects x
	WHERE x.namespace='username' AND x.subject=(` + externalUsernameSubject + `) AND x.user_id<>u.id))`

// IDs and usernames share an OIDC issuer. Keep decimal usernames distinct from numeric IDs.
const externalUsernameSubject = `CASE WHEN u.username ~ '^[1-9][0-9]*$' THEN 'user:'||u.username ELSE u.username END`

func (s *Store) AvailableExternalApps(ctx context.Context, userID int64) ([]ExternalApp, error) {
	rows, err := s.DB.QueryContext(ctx, "SELECT a.client_id,a.name,a.initiate_login_uri FROM external_apps a JOIN users u ON u.id=$1 WHERE "+externalEligibleUser+" ORDER BY a.name,a.id", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var apps []ExternalApp
	for rows.Next() {
		var app ExternalApp
		if err := rows.Scan(&app.ClientID, &app.Name, &app.InitiateLoginURI); err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

func (s *Store) ExternalAppLoginURI(ctx context.Context, clientID string, userID int64) (string, error) {
	var uri string
	err := s.DB.QueryRowContext(ctx, "SELECT a.initiate_login_uri"+externalEligibility+" AND a.initiate_login_uri<>''", clientID, userID).Scan(&uri)
	return uri, err
}

func lockExternalApp(ctx context.Context, tx *sql.Tx, clientID string) error {
	var id int64
	// A separate statement takes the lock before reading the ACL. If an update
	// was in progress, the subsequent read gets its committed membership changes.
	return tx.QueryRowContext(ctx, "SELECT id FROM external_apps WHERE client_id=$1 AND deleted_at IS NULL FOR SHARE", clientID).Scan(&id)
}

func (s *Store) ExternalAppAllowed(ctx context.Context, clientID string, userID int64) (bool, error) {
	var allowed bool
	err := s.DB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1"+externalEligibility+")", clientID, userID).Scan(&allowed)
	return allowed, err
}

func (s *Store) ExternalSubject(ctx context.Context, clientID string, userID int64) (string, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var source, username string
	if err = lockExternalApp(ctx, tx, clientID); err != nil {
		return "", err
	}
	err = tx.QueryRowContext(ctx, "SELECT a.subject_source,"+externalUsernameSubject+externalEligibility+" FOR SHARE OF u", clientID, userID).Scan(&source, &username)
	if err != nil {
		return "", err
	}
	if source == "id" {
		return strconv.FormatInt(userID, 10), tx.Commit()
	}
	namespace := clientID
	if source == "instance" {
		namespace = ""
	} else if source == "username" {
		namespace = "username"
	}
	var sub string
	err = tx.QueryRowContext(ctx, "SELECT subject FROM external_subjects WHERE namespace=$1 AND user_id=$2", namespace, userID).Scan(&sub)
	if errors.Is(err, sql.ErrNoRows) {
		candidate := username
		if source != "username" {
			// The leading character cannot begin a username or numeric ID.
			candidate = "_" + externalRandom()
		}
		// A conflicting username remains permanently owned by its original account.
		_, err = tx.ExecContext(ctx, "INSERT INTO external_subjects(namespace,user_id,subject) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", namespace, userID, candidate)
		if err == nil {
			err = tx.QueryRowContext(ctx, "SELECT subject FROM external_subjects WHERE namespace=$1 AND user_id=$2", namespace, userID).Scan(&sub)
		}
	}
	if err != nil {
		return "", err
	}
	return sub, tx.Commit()
}

func (s *Store) ExternalConsentCovers(ctx context.Context, clientID string, userID int64, scopes []string) (bool, error) {
	var covers bool
	err := s.DB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1"+externalEligibility+` AND EXISTS
		(SELECT 1 FROM external_consents c WHERE c.client_id=a.client_id AND c.user_id=u.id AND c.deleted_at IS NULL AND c.scopes @> $3::text[]))`, clientID, userID, scopes).Scan(&covers)
	return covers, err
}

func (s *Store) SaveExternalConsent(ctx context.Context, clientID string, userID int64, scopes []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var allowed int
	if err = lockExternalApp(ctx, tx, clientID); err != nil {
		return err
	}
	err = tx.QueryRowContext(ctx, "SELECT 1"+externalEligibility+" FOR SHARE OF u", clientID, userID).Scan(&allowed)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO external_consents(client_id,user_id,scopes) VALUES($1,$2,$3)
		ON CONFLICT(client_id,user_id) DO UPDATE SET scopes=CASE WHEN external_consents.deleted_at IS NULL
		THEN ARRAY(SELECT DISTINCT unnest(external_consents.scopes || EXCLUDED.scopes)) ELSE EXCLUDED.scopes END,deleted_at=NULL`, clientID, userID, scopes)
	if err != nil {
		return err
	}
	return tx.Commit()
}
