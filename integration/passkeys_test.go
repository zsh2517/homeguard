package integration

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

type passkeyOptions struct {
	Ceremony string
	Options  struct {
		PublicKey struct {
			Challenge              string
			User                   struct{ ID string }
			RP                     struct{ ID string }
			RPID                   string
			AuthenticatorSelection struct{ ResidentKey, UserVerification string }
			UserVerification       string
			AllowCredentials       []struct{ ID string }
		}
	}
}

type testPasskey struct {
	key    *ecdsa.PrivateKey
	id     []byte
	handle string
}

func passkeyBegin(t *testing.T, res response) passkeyOptions {
	t.Helper()
	var opts passkeyOptions
	if err := json.Unmarshal(res.body, &opts); err != nil {
		t.Fatal(err)
	}
	if opts.Ceremony == "" || opts.Options.PublicKey.Challenge == "" {
		t.Fatal("missing challenge")
	}
	return opts
}

func passkeyClientData(t *testing.T, ceremony, origin, challenge string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"type": ceremony, "origin": origin, "challenge": challenge})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (k testPasskey) response(t *testing.T, options passkeyOptions, origin string, register bool) string {
	t.Helper()
	pk := options.Options.PublicKey
	raw := base64.RawURLEncoding.EncodeToString
	headers := map[string]any{}
	var clientData []byte
	rpid := pk.RPID
	if register {
		rpid = pk.RP.ID
	}
	hash := sha256.Sum256([]byte(rpid))
	authData := bytes.NewBuffer(hash[:])
	if register {
		clientData = passkeyClientData(t, "webauthn.create", origin, pk.Challenge)
		authData.WriteByte(0x45) // User present, verified, attested credential data.
		authData.Write(make([]byte, 4+16))
		_ = binary.Write(authData, binary.BigEndian, uint16(len(k.id)))
		authData.Write(k.id)
		publicKey := map[int]any{1: 2, 3: -7, -1: 1, -2: k.key.X.FillBytes(make([]byte, 32)), -3: k.key.Y.FillBytes(make([]byte, 32))}
		cose, err := cbor.Marshal(publicKey)
		if err != nil {
			t.Fatal(err)
		}
		authData.Write(cose)
		obj, err := cbor.Marshal(map[string]any{"fmt": "none", "authData": authData.Bytes(), "attStmt": map[string]any{}})
		if err != nil {
			t.Fatal(err)
		}
		headers["attestationObject"] = raw(obj)
	} else {
		clientData = passkeyClientData(t, "webauthn.get", origin, pk.Challenge)
		authData.WriteByte(0x05)
		authData.Write(make([]byte, 4)) // Authenticator without a signature counter.
		hash := sha256.Sum256(clientData)
		toSign := sha256.Sum256(append(bytes.Clone(authData.Bytes()), hash[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, k.key, toSign[:])
		if err != nil {
			t.Fatal(err)
		}
		headers["signature"] = raw(sig)
		headers["authenticatorData"] = raw(authData.Bytes())
		headers["userHandle"] = k.handle
	}
	headers["clientDataJSON"] = raw(clientData)
	msg, err := json.Marshal(map[string]any{"type": "public-key", "rawId": raw(k.id), "id": raw(k.id), "response": headers, "clientExtensionResults": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	return string(msg)
}

func TestControlPasskeys(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" {
		t.Skip("set GATEWAY_TEST_BINARY to run WebAuthn integration")
	}
	control, _ := startServer(t, exe, false)
	admin := browser(t)
	request(t, admin, "POST", control+"/api/login", map[string]string{"username": "admin", "password": os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")}, 200)
	username := fmt.Sprintf("passkey-%d", time.Now().UnixNano())
	const password = "local-passkey-test-only"
	created := request(t, admin, "POST", control+"/api/users", map[string]any{"username": username, "role": "user", "enabled": true, "password": password}, 201)
	var u struct{ ID int64 }
	if err := json.Unmarshal(created.body, &u); err != nil || u.ID == 0 {
		t.Fatal("missing created user")
	}
	t.Cleanup(func() { request(t, admin, "DELETE", fmt.Sprintf("%s/api/users/%d", control, u.ID), nil, 204) })
	owner := browser(t)
	request(t, owner, "POST", control+"/api/login", map[string]string{"username": username, "password": password}, 200)
	csrf := formValue(t, request(t, owner, "GET", control+"/profile", nil, 200), "csrf_token")
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, mode := range []string{"named", "discoverable"} {
		t.Run(mode, func(t *testing.T) {
			start := url.Values{"csrf_token": {csrf}, "mode": {mode}, "label": {mode + "-device"}}
			options := passkeyBegin(t, request(t, owner, "POST", control+"/profile/passkeys/begin", start, 200))
			expectResident := "discouraged"
			if mode == "discoverable" {
				expectResident = "required"
			}
			if selection := options.Options.PublicKey.AuthenticatorSelection; selection.ResidentKey != expectResident || selection.UserVerification != "required" {
				t.Fatal("incorrect authenticator selection")
			}
			private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			key := testPasskey{key: private, id: make([]byte, 32), handle: options.Options.PublicKey.User.ID}
			rand.Read(key.id)
			finish := url.Values{"csrf_token": {csrf}, "ceremony": {options.Ceremony}, "credential": {key.response(t, options, control, true)}}
			created := request(t, owner, "POST", control+"/profile/passkeys/finish", finish, 200)
			var result struct{ Redirect string }
			if json.Unmarshal(created.body, &result) != nil || result.Redirect != "/profile?added=1#passkeys" {
				t.Fatal("successful registration must refresh the saved passkey list")
			}
			profile := request(t, owner, "GET", control+result.Redirect, nil, 200)
			if !strings.Contains(string(profile.body), mode+"-device") || !strings.Contains(string(profile.body), "通行密钥已添加") {
				t.Fatal("profile missing registered passkey or confirmation")
			}
			request(t, owner, "POST", control+"/profile/passkeys/finish", finish, 400)
			var id int64
			if err := db.QueryRow("SELECT id FROM passkeys WHERE user_id=$1 AND label=$2 AND deleted_at IS NULL", u.ID, mode+"-device").Scan(&id); err != nil {
				t.Fatal(err)
			}
			signIn := func(flow, origin string, want int) {
				t.Helper()
				visitor := browser(t)
				token := formValue(t, request(t, visitor, "GET", control+"/login", nil, 200), "csrf_token")
				params := url.Values{"mode": {flow}, "csrf_token": {token}, "continue": {"/oidc/authorize?test=passkey"}}
				if flow == "named" {
					params.Set("username", username)
				}
				o := passkeyBegin(t, request(t, visitor, "POST", control+"/passkeys/login/begin", params, 200))
				if o.Options.PublicKey.UserVerification != "required" || (flow == "discoverable") != (len(o.Options.PublicKey.AllowCredentials) == 0) {
					t.Fatal("incorrect login options")
				}
				assertion := url.Values{"ceremony": {o.Ceremony}, "credential": {key.response(t, o, origin, false)}, "csrf_token": {token}}
				// A fresh browser with its own valid CSRF token cannot consume this challenge.
				other := browser(t)
				otherToken := formValue(t, request(t, other, "GET", control+"/login", nil, 200), "csrf_token")
				assertion.Set("csrf_token", otherToken)
				request(t, other, "POST", control+"/passkeys/login/finish", assertion, 400)
				assertion.Set("csrf_token", token)
				res := request(t, visitor, "POST", control+"/passkeys/login/finish", assertion, want)
				if want == 200 {
					if !strings.Contains(string(res.body), "/oidc/authorize?test=passkey") {
						t.Fatal("local OIDC continuation was lost")
					}
					if !bytes.Contains(request(t, visitor, "GET", control+"/api/me", nil, 200).body, []byte(username)) {
						t.Fatal("missing local session")
					}
					request(t, visitor, "POST", control+"/passkeys/login/finish", assertion, 400)
				} else {
					request(t, visitor, "GET", control+"/api/me", nil, 401)
				}
			}
			signIn("named", "http://wrong-origin.test", 401)
			signIn("named", control, 200)
			if mode == "named" {
				signIn("discoverable", control, 401)
			} else {
				signIn("discoverable", control, 200)
			}
			path := control + "/profile/passkeys/" + strconv.FormatInt(id, 10) + "/delete"
			adminCsrf := formValue(t, request(t, admin, "GET", control+"/profile", nil, 200), "csrf_token")
			request(t, admin, "POST", path, url.Values{"csrf_token": {adminCsrf}}, 404)
			request(t, owner, "POST", path, url.Values{"csrf_token": {"wrong"}}, 403)
			request(t, owner, "POST", path, url.Values{"csrf_token": {csrf}}, 200)
			signIn(mode, control, 401)
			var archived bool
			if err := db.QueryRow("SELECT deleted_at IS NOT NULL FROM passkeys WHERE id=$1", id).Scan(&archived); err != nil || !archived {
				t.Fatal("credential was not soft deleted")
			}
		})
	}
	t.Run("logout during registration", func(t *testing.T) {
		label := "session-revocation"
		options := passkeyBegin(t, request(t, owner, "POST", control+"/profile/passkeys/begin",
			url.Values{"csrf_token": {csrf}, "label": {label}, "mode": {"discoverable"}}, 200))
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key := testPasskey{key: private, id: make([]byte, 32), handle: options.Options.PublicKey.User.ID}
		rand.Read(key.id)
		form := url.Values{"csrf_token": {csrf}, "ceremony": {options.Ceremony}, "credential": {key.response(t, options, control, true)}}
		lock, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		if _, err := lock.Exec("SELECT id FROM users WHERE id=$1 FOR UPDATE", u.ID); err != nil {
			t.Fatal(err)
		}
		done := make(chan int, 1)
		go func() {
			res, err := owner.PostForm(control+"/profile/passkeys/finish", form)
			if err != nil {
				done <- 0
				return
			}
			res.Body.Close()
			done <- res.StatusCode
		}()
		// Wait until the request passes its outer session check and consumes
		// the challenge. Its transaction now waits for the account row.
		deadline := time.Now().Add(6 * time.Second)
		for {
			var consumed bool
			if err := db.QueryRow("SELECT NOT EXISTS (SELECT FROM passkey_challenges WHERE id=$1)", options.Ceremony).Scan(&consumed); err != nil {
				t.Fatal(err)
			}
			if consumed {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("registration did not reach the account lock")
			}
			time.Sleep(10 * time.Millisecond)
		}
		request(t, owner, "POST", control+"/api/logout", map[string]any{}, 204)
		if err := lock.Commit(); err != nil {
			t.Fatal(err)
		}
		if status := <-done; status != 401 {
			t.Fatalf("registration after logout returned %d", status)
		}
		var exists bool
		if err := db.QueryRow("SELECT EXISTS(SELECT FROM passkeys WHERE user_id=$1 AND label=$2)", u.ID, label).Scan(&exists); err != nil || exists {
			t.Fatal("revoked session enrolled a passkey")
		}
	})
}
