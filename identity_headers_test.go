package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"homelab-gateway/internal/store"
)

func TestProxyReplacesReservedIdentityHeadersAndTrailers(t *testing.T) {
	type received struct{ headers, trailers http.Header }
	seen := make(chan received, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		seen <- received{r.Header.Clone(), r.Trailer.Clone()}
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}))
	defer upstream.Close()
	settings := store.DefaultIdentityHeaders()
	settings.UID = store.IdentityHeader{Enabled: true, Name: "X-Tenant-Uid"}
	settings.Username.Enabled = false
	settings.Email.Enabled = true
	site := store.Site{ID: 61, Enabled: true, Policy: "public", UpstreamURL: upstream.URL, IdentityHeaders: &settings}
	d := proxyForTest(&site)
	for _, enabled := range []bool{false, true} {
		settings.Enabled = enabled
		req := httptest.NewRequest("POST", "http://photos.test/headers", strings.NewReader("stream"))
		req.ContentLength = -1
		req.Header.Set("Connection", "X-Tenant-Uid")
		req.Header.Add("X-Tenant-Uid", "client")
		req.Header.Add("X-Tenant-Uid", "duplicate")
		req.Header.Set("X_Tenant_Uid", "alias")
		req.Header.Set("X-Homeguard-UID", "default")
		req.Header.Set("X-Homeguard-Username", "disabled")
		req.Header.Set("X-App-Header", "unrelated")
		req.Trailer = http.Header{"X-Homeguard-Password": {"trailer"}, "X_Tenant_Uid": {"trailer"}}
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("proxy status %d", rec.Code)
		}
		got := <-seen
		if got.headers.Get("X-App-Header") != "unrelated" || len(got.trailers) != 0 {
			t.Fatal("unrelated header was lost or reserved trailer was forwarded")
		}
		for _, name := range []string{"X-Homeguard-Username", "X-Homeguard-UID", "X_Tenant_Uid", "X-Homeguard-Password"} {
			if len(got.headers.Values(name)) != 0 {
				t.Errorf("client-controlled %s forwarded", name)
			}
		}
		uid, email := got.headers.Values("X-Tenant-Uid"), got.headers.Values("X-Homeguard-Email")
		if enabled {
			if len(uid) != 1 || uid[0] != "0" || len(email) != 1 || email[0] != "" {
				t.Errorf("wrong anonymous headers, uid=%q email=%q", uid, email)
			}
			if rec.Header().Get("Cache-Control") != "private, no-store" {
				t.Error("identity-dependent public response is cacheable")
			}
		} else if len(uid) != 0 || len(email) != 0 {
			t.Error("disabled site supplied identity")
		}
	}
}

func TestIdentityJWEAuthenticatesPayloadAndRequest(t *testing.T) {
	config := store.DefaultIdentityHeaders()
	config.Enabled, config.HasKey = true, true
	config.UID.Enabled, config.Email.Enabled, config.Password.Enabled, config.Data.Enabled = true, true, true, true
	config.Password.Name = "X-Access-Phrase"
	principal := store.SitePrincipal{Method: "password", UID: -1, PasswordID: 71, PasswordName: "设备🔒", PasswordValue: "test password"}
	key := bytes.Repeat([]byte{0x5f}, 32)
	tr := identityTransport{site: store.Site{ID: 12, IdentityHeaders: &config}, principal: principal, key: base64.RawURLEncoding.EncodeToString(key)}
	target := "/base/anything%2Ffoo?x=a%2Fb"
	expectedHash := sha256.Sum256([]byte(target))
	req := httptest.NewRequest("PUT", "http://up.test"+target, nil)
	var lastID, lastUID string
	for round := 0; round < 2; round++ {
		if err := tr.setHeaders(req); err != nil {
			t.Fatal(err)
		}
		var requestID string
		for _, name := range []string{config.UID.Name, config.Email.Name, config.Password.Name, config.Data.Name} {
			value := req.Header.Get(name)
			jwe, err := jose.ParseEncryptedCompact(value, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A256GCM})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := jwe.Decrypt(key)
			if err != nil {
				t.Fatalf("%s decryption: %v", name, err)
			}
			protected := jwe.Header.ExtraHeaders
			if protected["typ"] != identityJWEType || protected["cty"] != "application/json" || protected["site_id"] != float64(12) ||
				protected["field"] != strings.ToLower(name) || protected["htm"] != "PUT" ||
				protected["htu"] != base64.RawURLEncoding.EncodeToString(expectedHash[:]) || protected["iat"] == nil {
				t.Errorf("JWE metadata did not bind site/field/request: %v", protected)
			}
			id, _ := protected["jti"].(string)
			if id == "" || id == lastID || (requestID != "" && requestID != id) {
				t.Fatal("inconsistent/reused request ID")
			}
			requestID = id
			var scalar string
			if name != config.Data.Name && json.Unmarshal(raw, &scalar) != nil {
				t.Fatal("single-value JWE did not decrypt to a JSON string")
			}
			switch name {
			case config.UID.Name:
				if scalar != "-1" || lastUID == value {
					t.Fatal("invalid or repeated encrypted UID")
				}
				lastUID = value
			case config.Email.Name:
				if scalar != "" {
					t.Fatal("independent password has an email")
				}
			case config.Password.Name:
				if scalar != principal.PasswordValue {
					t.Fatal("invalid password value")
				}
			case config.Data.Name:
				var data map[string]any
				if json.Unmarshal(raw, &data) != nil || data["password_name"] != principal.PasswordName || data["password_id"] != float64(71) ||
					data["method"] != "password" || data["password"] != nil || bytes.Contains(raw, []byte(principal.PasswordValue)) {
					t.Fatal("wrong full-identity payload")
				}
			}
		}
		lastID = requestID
	}
	pieces := strings.Split(lastUID, ".")
	tag, _ := base64.RawURLEncoding.DecodeString(pieces[4])
	tag[0] ^= 1
	pieces[4] = base64.RawURLEncoding.EncodeToString(tag)
	modified, err := jose.ParseEncryptedCompact(strings.Join(pieces, "."), []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := modified.Decrypt(key); err == nil {
		t.Fatal("modified JWE authenticated")
	}
}

func TestPlainIdentityValuesRoundTripThroughHTTP(t *testing.T) {
	settings := store.DefaultIdentityHeaders()
	settings.Enabled, settings.Username.Enabled, settings.Data.Enabled = true, true, true
	name := " 设备🔒\r\n\x7f"
	tr := identityTransport{site: store.Site{IdentityHeaders: &settings}, principal: store.SitePrincipal{Method: "account", UID: 1, Username: name}}
	req := httptest.NewRequest("GET", "http://up.test/headers", nil)
	if err := tr.setHeaders(req); err != nil {
		t.Fatal(err)
	}
	encoded, ok := strings.CutPrefix(req.Header.Get(settings.Username.Name), "b64url.")
	plain, err := base64.RawURLEncoding.DecodeString(encoded)
	if !ok || err != nil || string(plain) != name || plainIdentityValue("b64url.test") == "b64url.test" {
		t.Fatal("single value encoding lost data or used an ambiguous prefix")
	}
	var data map[string]any
	raw := req.Header.Get(settings.Data.Name)
	if err := json.Unmarshal([]byte(raw), &data); err != nil || data["username"] != name || strings.ContainsAny(raw, "🔒\x7f\r\n") {
		t.Fatal("full identity is not HTTP-safe JSON")
	}
}

func TestIdentityKeyFailureDoesNotForward(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request sent upstream after key failure")
	}))
	defer upstream.Close()
	config := store.DefaultIdentityHeaders()
	config.Enabled, config.HasKey, config.UID.Enabled = true, true, true
	site := store.Site{Enabled: true, UpstreamURL: upstream.URL, IdentityHeaders: &config}
	d := proxyForTest(&site)
	for _, key := range []string{"", "invalid"} {
		d.identityKey = func(context.Context, store.Site) (string, error) { return key, nil }
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, httptest.NewRequest("GET", "http://app.test/", nil))
		if rec.Code < 500 {
			t.Errorf("unexpected status %d", rec.Code)
		}
	}
}
