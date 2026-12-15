package accesslog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRecordRequestWithoutSecrets(t *testing.T) {
	const marker = "do-not-log"
	original := httptest.NewRequest("POST", "http://site.test/photos%2F2026?tag=a+b&tag=c%2Fd&%74okEn=do-not-log&view=list", strings.NewReader(marker))
	original.Header.Set("Content-Type", "multipart/form-data; boundary="+marker)
	original.Header.Set("Authorization", "Bearer "+marker)
	original.Header.Set("Cookie", "hg_session="+marker)
	original.Header.Set("Referer", "https://user:"+marker+"@app.test/home?q="+marker+"#"+marker)
	w := httptest.NewRecorder()
	rec, r := Observe(w, original, time.Now().Add(-time.Second), true)
	defer r.Body.Close()
	e := Current(r)
	if e == nil || Current(original) != nil || r.URL.RequestURI() != original.URL.RequestURI() {
		t.Fatal("failed to isolate request metadata")
	}
	e.AuthMethod, e.AuthResult = "account", "success"
	e.SessionRef = SessionRef("session-" + marker)
	n, err := io.CopyN(io.Discard, r.Body, 3)
	if err != nil || n != 3 {
		t.Fatal("could not consume partial body")
	}
	rec.Details.Upstream = "upstream.test"
	rec.Upstream(&http.Response{StatusCode: 201})
	rec.Header().Set("Content-Type", "text/html; charset=utf-8")
	rec.Header().Set("Set-Cookie", "session="+marker)
	rec.WriteHeader(201)
	if _, err = rec.Write([]byte(marker)); err != nil {
		t.Fatal(err)
	}
	if err = http.NewResponseController(rec).Flush(); err != nil || !w.Flushed {
		t.Fatal("flush did not reach original writer")
	}
	entry := rec.Finish(false)
	if entry.AuthMethod != "account" || entry.AuthResult != "success" || len(entry.SessionRef) != 32 ||
		entry.RequestBytes != 3 || entry.ResponseBytes != int64(len(marker)) || entry.Status != 201 || entry.DurationUS < 1_000_000 ||
		entry.IP != "192.0.2.1" || entry.Path != "/photos%2F2026" || entry.Query != "tag=a+b&tag=c%2Fd&%74okEn=[redacted]&view=list" ||
		entry.Referer != "https://app.test/home" || entry.Details.UpstreamStatus != 201 || entry.Details.HeaderUS < 1_000_000 ||
		entry.Details.ResponseType != "text/html" || entry.Details.RequestType != "multipart/form-data" {
		t.Fatalf("bad record: %+v %+v", entry, entry.Details)
	}
	wire, err := json.Marshal(entry)
	if err != nil || strings.Contains(string(wire), marker) {
		t.Fatal("sensitive data entered node payload")
	}
	batch, err := BatchJSON([]Entry{entry})
	if err != nil || strings.Contains(string(batch), marker) || !strings.Contains(string(batch), "[redacted]") {
		t.Fatal("controller received an unsafe batch")
	}
}

// httptest.ResponseRecorder treats an interim status as a final one.
type interimWriter struct{ *httptest.ResponseRecorder }

func (w interimWriter) WriteHeader(code int) {
	if code >= 200 {
		w.ResponseRecorder.WriteHeader(code)
	}
}

func TestRecordProtocolCases(t *testing.T) {
	for _, tc := range []struct {
		method    string
		code      int
		cancelled bool
		bytes     int64
	}{
		{"GET", 200, false, 1}, {"HEAD", 200, false, 0}, {"GET", 101, false, 0}, {"GET", 499, true, 0},
	} {
		w := httptest.NewRecorder()
		rec, _ := Observe(interimWriter{w}, httptest.NewRequest(tc.method, "/", nil), time.Now(), false)
		switch tc.code {
		case 200:
			rec.WriteHeader(103)
			_, _ = rec.Write([]byte("x"))
		case 101:
			rec.Upstream(&http.Response{StatusCode: 101})
		}
		entry := rec.Finish(tc.cancelled)
		if entry.Status != tc.code || entry.ResponseBytes != tc.bytes || entry.Details != nil {
			t.Errorf("%s want %d and %d B, got %+v", tc.method, tc.code, tc.bytes, entry)
		}
	}
}

func TestSanitizeQueryAndReference(t *testing.T) {
	for _, query := range []string{
		"pass_word=secret", "api-key=secret", "S%65ssion=secret", "bad%2=secret",
		"name=user;password=secret", "next=secret", "code=secret", "nested=%2Fcb%3Faccess_token%3Dsecret",
		"user%5Bpassword%5D=secret", "name=secret%", "token%3Dsecret", "q=secret" + strings.Repeat("x", 8192),
	} {
		if strings.Contains(maskedQuery(query), "secret") {
			t.Errorf("not masked: %.40s", query)
		}
	}
	raw := strings.Repeat("x", 43)
	h := sha256.Sum256([]byte(raw))
	ref := SessionRef(raw)
	if len(ref) != 32 || ref != SessionRef(raw) || ref == SessionRef(raw+"1") || strings.HasPrefix(hex.EncodeToString(h[:]), ref) {
		t.Fatal("unstable or non-separated reference")
	}
	entry := Entry{Method: "bad\x00method", IP: "invalid", SessionRef: strings.Repeat("z", 32), UserAgent: strings.Repeat("中", 512)}
	entry.sanitize()
	if entry.Method != "bad method" || entry.IP != "" || entry.SessionRef != "" || !utf8.ValidString(entry.UserAgent) || len(entry.UserAgent) > 512 {
		t.Fatal("unsafe values survived sanitization")
	}
}
