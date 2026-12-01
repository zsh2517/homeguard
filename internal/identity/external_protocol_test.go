package identity

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFormPostAuthorization(t *testing.T) {
	values := url.Values{"client_id": {"ext_example"}, "scope": {"openid email"}, "state": {"state+/="}}
	s := &Service{provider: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.RequestURI != authorizePath+"?"+values.Encode() {
			t.Errorf("unexpected continuation: %s %s", r.Method, r.RequestURI)
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	for _, tc := range []struct {
		query, form, mediaType string
		status                 int
	}{
		{"", values.Encode(), "application/x-www-form-urlencoded; charset=UTF-8", 204},
		{"?client_id=ext_other", values.Encode(), "application/x-www-form-urlencoded", 400},
		{"", values.Encode() + "&state=twice", "application/x-www-form-urlencoded", 400},
		{"", values.Encode(), "application/json", 415},
	} {
		r := httptest.NewRequest(http.MethodPost, authorizePath+tc.query, strings.NewReader(tc.form))
		r.Header.Set("Content-Type", tc.mediaType)
		w := httptest.NewRecorder()
		s.authorize(w, r)
		if w.Code != tc.status {
			t.Errorf("POST %q (%s): status %d, want %d", tc.query, tc.mediaType, w.Code, tc.status)
		}
	}
}

func TestPublicClientProtocolCORS(t *testing.T) {
	s := &Service{provider: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })}
	for _, path := range []string{tokenPath, "/oidc/userinfo", "/oidc/jwks"} {
		for _, method := range []string{http.MethodPost, http.MethodOptions} {
			r := httptest.NewRequest(method, path, nil)
			r.Header.Set("Origin", "https://app.example")
			r.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
			w := httptest.NewRecorder()
			s.protocolEndpoint(w, r)
			if origin := w.Header().Get("Access-Control-Allow-Origin"); origin != "*" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
				t.Errorf("%s %s: unexpected CORS headers", method, path)
			}
			if method == http.MethodOptions && (w.Code != http.StatusNoContent || !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "Authorization")) {
				t.Errorf("preflight denied at %s", path)
			}
		}
	}
}

func TestReauthenticationBoundToRequestAndNewSession(t *testing.T) {
	s := &Service{formKey: []byte(randomValue())}
	req := httptest.NewRequest(http.MethodGet, authorizePath+"?client_id=ext_one&state=abc", nil)
	flow := reauthCookie(req)
	now := time.Now()
	// Encode issuance exactly as the login redirect does.
	data := strconv.FormatInt(now.Unix(), 10) + "." + digest("old")
	flow.Value = data + "." + s.reauthMAC(flow.Name, data)
	req.AddCookie(flow)
	if s.reauthenticated(req, flow.Name, "old", now) || s.reauthenticated(req, flow.Name, "new", now.Add(-10*time.Second)) {
		t.Fatal("accepted an existing session as a fresh login")
	}
	for _, q := range []string{"client_id=ext_one&state=abc", "state=abc&client_id=ext_one&hg_consent_ticket=new"} {
		req.URL.RawQuery = q
		if !s.reauthenticated(req, reauthCookie(req).Name, "new", now) {
			t.Fatal("fresh login proof was lost during consent")
		}
	}
	req.URL.RawQuery = "client_id=ext_two&state=abc"
	if s.reauthenticated(req, reauthCookie(req).Name, "new", now) {
		t.Fatal("accepted a fresh login proof for another client")
	}
}
