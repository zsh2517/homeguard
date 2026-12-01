package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	jose "github.com/go-jose/go-jose/v4"
	"homelab-gateway/internal/store"
)

const identityJWEType = "homeguard-identity+jwe"

type identityTransport struct {
	next      http.RoundTripper
	site      store.Site
	principal store.SitePrincipal
	key       string
}

func (t identityTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	if err := t.setHeaders(out); err != nil {
		if out.Body != nil {
			out.Body.Close()
		}
		return nil, err
	}
	return t.next.RoundTrip(out)
}

func identityFields(h store.IdentityHeaders) [7]store.IdentityHeader {
	return [7]store.IdentityHeader{h.UID, h.Username, h.Email, h.PasswordID, h.PasswordName, h.Password, h.Data}
}

// CGI/WSGI stacks can map dashes and underscores to the same environment key.
// Remove both spellings from the incoming headers and declared request trailers.
func removeIdentityHeaders(h http.Header, reserved map[string]bool) {
	for name := range h {
		normalized := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
		if reserved[normalized] {
			delete(h, name)
		}
	}
}

func (t identityTransport) setHeaders(out *http.Request) error {
	defaults := identityFields(store.DefaultIdentityHeaders())
	config := t.site.IdentityHeaders
	fields := defaults
	if config != nil {
		fields = identityFields(*config)
	}
	reserved := make(map[string]bool, len(defaults)+len(fields))
	for i, field := range fields {
		reserved[strings.ToLower(defaults[i].Name)] = true
		if field.Name != "" {
			reserved[strings.ToLower(field.Name)] = true
		} else {
			fields[i].Name = defaults[i].Name
		}
	}
	removeIdentityHeaders(out.Header, reserved)
	removeIdentityHeaders(out.Trailer, reserved)
	if config == nil || !config.Enabled {
		return nil
	}
	now := time.Now().UTC()
	p := t.principal
	var passwordID, data string
	if p.Method == "password" {
		passwordID = strconv.FormatInt(p.PasswordID, 10)
	}
	if config.Data.Enabled {
		payload := struct {
			SiteID       int64  `json:"site_id"`
			UID          int64  `json:"uid"`
			Method       string `json:"method"`
			Username     string `json:"username"`
			Email        string `json:"email"`
			PasswordID   int64  `json:"password_id"`
			PasswordName string `json:"password_name"`
			IssuedAt     string `json:"issued_at"`
		}{t.site.ID, p.UID, p.Method, p.Username, p.Email, p.PasswordID, p.PasswordName, now.Format(time.RFC3339)}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		data = asciiJSON(string(raw))
	}
	values := [...]string{strconv.FormatInt(p.UID, 10), p.Username, p.Email, passwordID, p.PasswordName, p.PasswordValue, data}
	var key []byte
	var options jose.EncrypterOptions
	if config.HasKey {
		var err error
		key, err = base64.RawURLEncoding.Strict().DecodeString(t.key)
		if err != nil || len(key) != 32 {
			return fmt.Errorf("invalid upstream identity key for site %d", t.site.ID)
		}
		var requestID [16]byte
		rand.Read(requestID[:])
		target := sha256.Sum256([]byte(out.URL.RequestURI()))
		options.WithType(jose.ContentType(identityJWEType)).
			WithContentType("application/json").
			WithHeader("site_id", t.site.ID).
			WithHeader("iat", now.Unix()).
			WithHeader("jti", base64.RawURLEncoding.EncodeToString(requestID[:])).
			WithHeader("htm", out.Method).
			WithHeader("htu", base64.RawURLEncoding.EncodeToString(target[:]))
	}
	for i, field := range fields {
		if !field.Enabled {
			continue
		}
		value := values[i]
		if config.HasKey {
			options.WithHeader("field", strings.ToLower(field.Name))
			// Scalars are JSON strings (including ""). DATA is already a JSON object.
			payload := []byte(value)
			if i < len(fields)-1 {
				var err error
				payload, err = json.Marshal(value)
				if err != nil {
					return err
				}
			}
			sealed, err := sealIdentityValue(key, &options, payload)
			if err != nil {
				return err
			}
			value = sealed
		} else {
			value = plainIdentityValue(value)
		}
		out.Header.Set(field.Name, value)
	}
	return nil
}

func sealIdentityValue(key []byte, options *jose.EncrypterOptions, payload []byte) (string, error) {
	sealer, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: key}, options)
	if err != nil {
		return "", err
	}
	message, err := sealer.Encrypt(payload)
	if err != nil {
		return "", err
	}
	return message.CompactSerialize()
}

// Keep ordinary printable values directly usable; encode values that HTTP
// intermediaries would reject, trim or convert to a different character set.
func plainIdentityValue(value string) string {
	const prefix = "b64url."
	if strings.HasPrefix(value, prefix) || strings.TrimSpace(value) != value ||
		strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r > 0x7e }) >= 0 {
		return prefix + base64.RawURLEncoding.EncodeToString([]byte(value))
	}
	return value
}

// Keep the full-data header valid JSON even with international user/password names.
func asciiJSON(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x7f {
			b.WriteByte(byte(r))
		} else if r <= 0xffff {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			a, c := utf16.EncodeRune(r)
			fmt.Fprintf(&b, "\\u%04x\\u%04x", a, c)
		}
	}
	return b.String()
}
