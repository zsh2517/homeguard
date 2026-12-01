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
	"strconv"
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

// Sites are confidentially administered registrations. The browser client uses S256 PKCE.
func (p repository) Client(ctx context.Context, clientID string) (*goidc.Client, error) {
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

// The browser resumes the original authorization request after control-plane login.
// Consequently the OP's policy always terminates within the request.
func (repository) SaveSession(_ context.Context, s *goidc.AuthnSession) error {
	if s.Status == goidc.StatusPending {
		return errors.New("pending provider sessions unsupported")
	}
	return nil
}
func (repository) Session(context.Context, string) (*goidc.AuthnSession, error) {
	return nil, goidc.ErrNotFound
}

func (p repository) SaveGrant(ctx context.Context, g *goidc.Grant) error {
	data := *g
	data.AuthCode = "" // Only the hash of the redeemable code is persisted.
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
	_, err = p.DB.ExecContext(ctx, `INSERT INTO oidc_grants(id,code_hash,control_id,expires_at,payload)
        VALUES ($1,$2,$3,$4,$5)`, g.ID, digest(g.AuthCode), g.Store["sid"], time.Unix(int64(g.CreatedAt), 0).Add(time.Hour), raw)
	return err
}
func readGrant(row *sql.Row) (*goidc.Grant, error) {
	var raw []byte
	if err := row.Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, goidc.ErrNotFound
		}
		return nil, err
	}
	var g goidc.Grant
	return &g, json.Unmarshal(raw, &g)
}

const validGrant = `SELECT g.payload FROM oidc_grants g JOIN control_sessions cs ON cs.id=g.control_id
    JOIN users u ON u.id=cs.user_id
    JOIN sites s ON s.id=(g.payload->>'client_id')::bigint
    WHERE s.deleted_at IS NULL AND s.enabled AND s.user_auth AND u.deleted_at IS NULL AND u.enabled
    AND cs.expires_at>now() AND g.expires_at>now() AND `

func (p repository) Grant(ctx context.Context, id string) (*goidc.Grant, error) {
	return readGrant(p.DB.QueryRowContext(ctx, validGrant+"g.id=$1", id))
}
func (p repository) GrantByAuthCode(ctx context.Context, code string) (*goidc.Grant, error) {
	return readGrant(p.DB.QueryRowContext(ctx, validGrant+"g.code_hash=$1", digest(code)))
}
