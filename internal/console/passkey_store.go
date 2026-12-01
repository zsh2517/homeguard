package console

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-webauthn/webauthn/webauthn"
	"homelab-gateway/internal/store"
)

type passkeyRow struct {
	ID           int64
	Label        string
	Discoverable bool
}

func (c console) passkeyRows(ctx context.Context, userID int64) ([]passkeyRow, error) {
	rows, err := c.store.DB.QueryContext(ctx, `SELECT id,label,discoverable FROM passkeys
		WHERE user_id=$1 AND deleted_at IS NULL ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []passkeyRow
	for rows.Next() {
		var key passkeyRow
		if err = rows.Scan(&key.ID, &key.Label, &key.Discoverable); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

type passkeyUser struct {
	id          int64
	handle      []byte
	name        string
	credentials []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u passkeyUser) WebAuthnName() string                       { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

type passkeyDB interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// During completion the caller holds a transaction so disable, removal and
// competing authenticator counter updates serialize with local session issuance.
func (p passkeyService) account(ctx context.Context, db passkeyDB, id int64) (passkeyUser, error) {
	var u passkeyUser
	err := db.QueryRowContext(ctx, `SELECT id,username,uuid_send(passkey_handle) FROM users
		WHERE id=$1 AND enabled AND deleted_at IS NULL FOR SHARE`, id).Scan(&u.id, &u.name, &u.handle)
	if err != nil {
		return u, err
	}
	rows, err := db.QueryContext(ctx, `SELECT credential FROM passkeys WHERE user_id=$1 AND rp_id=$2
		AND deleted_at IS NULL ORDER BY id FOR UPDATE`, id, p.engine.Config.RPID)
	if err != nil {
		return u, err
	}
	defer rows.Close()
	for rows.Next() {
		var data []byte
		var key webauthn.Credential
		if err := rows.Scan(&data); err != nil {
			return u, err
		}
		if err := json.Unmarshal(data, &key); err != nil {
			return u, err
		}
		u.credentials = append(u.credentials, key)
	}
	return u, rows.Err()
}

type passkeyChallenge struct {
	Session      webauthn.SessionData
	UserID       int64
	Username     string
	Label        string
	Discoverable bool
	Continue     string
}

func challengeBinding(r *http.Request, purpose string) []byte {
	browser := csrfValue(r)
	if purpose == "register" {
		session, err := r.Cookie(store.ControlCookie)
		if err == nil {
			browser += ":" + session.Value
		}
	}
	sum := sha256.Sum256([]byte(browser))
	return sum[:]
}
func (p passkeyService) begin(w http.ResponseWriter, r *http.Request, purpose string, options any, state passkeyChallenge) {
	blob, err := json.Marshal(state)
	if err != nil {
		dbFailure(w, err)
		return
	}
	var random [32]byte
	rand.Read(random[:])
	id := base64.RawURLEncoding.EncodeToString(random[:])
	_, err = p.c.store.DB.ExecContext(r.Context(), `WITH expired AS (DELETE FROM passkey_challenges WHERE expires_at <= now())
		INSERT INTO passkey_challenges(id,binding,purpose,payload,expires_at)
		VALUES ($1,$2,$3,$4,now()+interval '5 minutes')`, id, challengeBinding(r, purpose), purpose, blob)
	if err != nil {
		dbFailure(w, err)
		return
	}
	passkeyJSON(w, map[string]any{"ceremony": id, "options": options})
}
func (p passkeyService) consume(w http.ResponseWriter, r *http.Request, purpose string) (passkeyChallenge, bool) {
	var state passkeyChallenge
	var blob []byte
	err := p.c.store.DB.QueryRowContext(r.Context(), `DELETE FROM passkey_challenges WHERE id=$1 AND binding=$2
		AND purpose=$3 AND expires_at>now() RETURNING payload`, r.PostForm.Get("ceremony"), challengeBinding(r, purpose), purpose).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "Passkey 请求已失效，请重新开始。", 400)
		return state, false
	}
	if err == nil {
		err = json.Unmarshal(blob, &state)
	}
	if err != nil {
		dbFailure(w, err)
		return state, false
	}
	return state, true
}
