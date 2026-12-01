package identity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luikyv/go-oidc/pkg/goidc"
	"homelab-gateway/internal/store"
)

type repository struct{ *store.Store }

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func loadKey(ctx context.Context, db *sql.DB) (*rsa.PrivateKey, error) {
	var der []byte
	read := func() error {
		return db.QueryRowContext(ctx, "SELECT private_der FROM oidc_keys WHERE singleton").Scan(&der)
	}
	err := read()
	if errors.Is(err, sql.ErrNoRows) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		if _, err = db.ExecContext(ctx, "INSERT INTO oidc_keys(singleton,private_der) VALUES(true,$1) ON CONFLICT DO NOTHING", x509.MarshalPKCS1PrivateKey(key)); err != nil {
			return nil, err
		}
		// Another instance may have won first startup.
		if err = read(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return x509.ParsePKCS1PrivateKey(der)
}

func isExternalClient(id string) bool { return strings.HasPrefix(id, "ext_") }

// Set only by the introspection route. The library authenticates the Basic
// secret, and grant lookup exposes only this client's tokens (RFC 7662 §2.2).
type introspectingClient struct{}
type tokenRequestScope struct{}

func (p repository) Client(ctx context.Context, clientID string) (*goidc.Client, error) {
	caller, introspecting := ctx.Value(introspectingClient{}).(string)
	if introspecting && (caller != clientID || !isExternalClient(caller)) {
		return nil, goidc.ErrNotFound
	}
	if isExternalClient(clientID) {
		app, err := p.ExternalApp(ctx, clientID)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !app.Enabled) {
			return nil, goidc.ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		if introspecting && app.ClientType != "confidential" {
			return nil, goidc.ErrNotFound
		}
		authn := goidc.AuthnMethodNone
		if app.ClientType == "confidential" {
			authn = goidc.AuthnMethodSecretBasic
		}
		subType := goidc.SubIdentifierPublic
		if app.SubjectSource == "app" {
			subType = goidc.SubIdentifierPairwise
		}
		return &goidc.Client{ID: app.ClientID, Secret: app.SecretHash, ClientMeta: goidc.ClientMeta{
			Name: app.Name, ApplicationType: goidc.ApplicationTypeWeb,
			RedirectURIs: app.RedirectURIs, PostLogoutRedirectURIs: app.PostLogoutRedirectURIs,
			GrantTypes: []goidc.GrantType{goidc.GrantAuthorizationCode}, ResponseTypes: []goidc.ResponseType{goidc.ResponseTypeCode},
			TokenAuthnMethod: authn, SubIdentifierType: subType, ScopeIDs: "openid profile email",
			CustomAttributes: map[string]any{"consent_policy": app.ConsentPolicy, "app_id": app.ID},
		}}, nil
	}
	id, err := strconv.ParseInt(clientID, 10, 64)
	if err != nil || id < 1 || strconv.FormatInt(id, 10) != clientID {
		return nil, goidc.ErrNotFound
	}
	site, err := p.SiteByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, goidc.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !site.Enabled || !site.UserAuth {
		return nil, goidc.ErrNotFound
	}
	redirects := []string{site.PublicURL + CallbackPath}
	for _, origin := range site.Aliases {
		redirects = append(redirects, origin+CallbackPath)
	}
	return &goidc.Client{ID: clientID, ClientMeta: goidc.ClientMeta{Name: site.Name, ApplicationType: goidc.ApplicationTypeWeb,
		RedirectURIs: redirects, GrantTypes: []goidc.GrantType{goidc.GrantAuthorizationCode},
		ResponseTypes: []goidc.ResponseType{goidc.ResponseTypeCode}, TokenAuthnMethod: goidc.AuthnMethodNone, ScopeIDs: "openid"}}, nil
}

var errManaged = errors.New("client registrations are managed by the administrator")

func (repository) SaveClient(context.Context, *goidc.Client) error { return errManaged }
func (repository) DeleteClient(context.Context, string) error      { return errManaged }

// Interactive login redirects to the original authorization URL. The OP
// validates it again after login, so no provider continuation ID is stored.
func (repository) SaveSession(context.Context, *goidc.AuthnSession) error { return nil }
func (repository) Session(context.Context, string) (*goidc.AuthnSession, error) {
	return nil, goidc.ErrNotFound
}

func (p repository) SaveGrant(ctx context.Context, g *goidc.Grant) error {
	data := *g
	data.AuthCode = "" // Only the hash of the redeemable code is persisted.
	data.Store = maps.Clone(g.Store)
	delete(data.Store, "profile")
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if g.RevokedAt != 0 {
		_, err := p.DB.ExecContext(ctx, "UPDATE oidc_grants SET consumed=true, payload=$2 WHERE id=$1", g.ID, raw)
		return err
	}
	if g.AuthCodeConsumedAt != 0 {
		res, err := p.DB.ExecContext(ctx, "UPDATE oidc_grants SET consumed=true,payload=$2 WHERE id=$1 AND NOT consumed", g.ID, raw)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err == nil && n != 1 {
			return errors.New("authorization code already consumed")
		}
		return err
	}
	const insert = `INSERT INTO oidc_grants(id,code_hash,control_id,expires_at,payload) `
	args := []any{g.ID, digest(g.AuthCode), g.Store["sid"], time.Unix(int64(g.CreatedAt), 0).Add(time.Hour), raw}
	if !isExternalClient(g.ClientID) {
		_, err = p.DB.ExecContext(ctx, insert+"VALUES ($1,$2,$3,$4,$5)", args...)
		return err
	}
	// Serialize new grants with administrative changes so a concurrently removed
	// membership cannot leave a usable grant behind when access is later restored.
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var appID int64
	if err = tx.QueryRowContext(ctx, "SELECT id FROM external_apps WHERE client_id=$1 AND deleted_at IS NULL FOR SHARE", g.ClientID).Scan(&appID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, insert+`SELECT $1,$2,cs.id,$4,$5 FROM control_sessions cs
		JOIN users u ON u.id=cs.user_id AND u.enabled AND u.deleted_at IS NULL
		JOIN external_apps a ON a.id=$6 AND a.enabled AND a.deleted_at IS NULL
		WHERE cs.id=$3 AND cs.expires_at>now() AND (a.all_users OR EXISTS(
			SELECT FROM external_app_users au WHERE au.client_id=a.client_id AND au.user_id=u.id AND au.deleted_at IS NULL))`,
		append(args, appID)...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.New("application authorization no longer valid")
	}
	return tx.Commit()
}
func readGrant(row *sql.Row) (*goidc.Grant, error) {
	var raw []byte
	var profile store.User
	if err := row.Scan(&raw, &profile.Username, &profile.Nickname, &profile.PrimaryEmail); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, goidc.ErrNotFound
		}
		return nil, err
	}
	var g goidc.Grant
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, err
	}
	if isExternalClient(g.ClientID) {
		g.Store["profile"] = profile
	}
	return &g, nil
}

const validGrant = `SELECT g.payload, u.username, u.nickname, coalesce(e.email,'') FROM oidc_grants g JOIN control_sessions cs ON cs.id=g.control_id
    JOIN users u ON u.id=cs.user_id
    LEFT JOIN user_emails e ON e.user_id=u.id AND e.is_primary AND e.deleted_at IS NULL
    WHERE u.deleted_at IS NULL AND u.enabled AND cs.expires_at>now() AND g.expires_at>now()
    AND (EXISTS(SELECT FROM sites s WHERE s.id::text=g.payload->>'client_id' AND s.deleted_at IS NULL
          AND s.enabled AND s.user_auth AND (s.policy IN ('authenticated','public') OR EXISTS(
            SELECT FROM site_grants sg WHERE sg.site_id=s.id AND sg.user_id=u.id AND sg.deleted_at IS NULL)))
      OR EXISTS(SELECT FROM external_apps a WHERE a.client_id=g.payload->>'client_id' AND a.deleted_at IS NULL
          AND a.enabled AND (a.all_users OR EXISTS(
            SELECT FROM external_app_users au WHERE au.client_id=a.client_id AND au.user_id=u.id AND au.deleted_at IS NULL))))
    AND `

func (p repository) Grant(ctx context.Context, id string) (*goidc.Grant, error) {
	if caller, ok := ctx.Value(introspectingClient{}).(string); ok {
		return readGrant(p.DB.QueryRowContext(ctx, validGrant+"g.id=$1 AND g.payload->>'client_id'=$2", id, caller))
	}
	return readGrant(p.DB.QueryRowContext(ctx, validGrant+"g.id=$1", id))
}
func (p repository) GrantByAuthCode(ctx context.Context, code string) (*goidc.Grant, error) {
	g, err := readGrant(p.DB.QueryRowContext(ctx, validGrant+"g.code_hash=$1", digest(code)))
	if err != nil {
		return nil, err
	}
	// go-oidc allows a client to request a subset during code exchange. Persist
	// that narrower grant so ID token claims and UserInfo obey the token's scope.
	if requested, _ := ctx.Value(tokenRequestScope{}).(string); requested != "" && isExternalClient(g.ClientID) {
		granted := strings.Fields(g.Scopes)
		effective := strings.Fields(requested)
		for _, scope := range effective {
			if !slices.Contains(granted, scope) {
				return g, nil // The provider rejects the unapproved scope.
			}
		}
		g.Scopes = requested
		if !slices.Contains(effective, "profile") {
			g.Username = ""
		}
	}
	return g, nil
}
