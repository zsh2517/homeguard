package certissuer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3/acme"
	"homelab-gateway/internal/store"
)

// Capture even debug events and standard-library logging. Tests using this
// helper must not run in parallel with a global transport or logger swap.
func captureDiagnostics(t *testing.T) *bytes.Buffer {
	t.Helper()
	old, writer, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() { slog.SetDefault(old); log.SetOutput(writer); log.SetFlags(flags) })
	buf := new(bytes.Buffer)
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return buf
}

func event(t *testing.T, buf *bytes.Buffer, name string) map[string]any {
	t.Helper()
	for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		var entry map[string]any
		if json.Unmarshal(line, &entry) != nil {
			t.Fatal("invalid structured event")
		}
		if entry["msg"] == name {
			return entry
		}
	}
	t.Fatalf("missing event %s", name)
	return nil
}

const (
	requestID = "45678123-1234-4567-8321-456789abcdef"
	bait      = "test-key test-secret Authorization=Signed-Secret https://api.invalid/?Token=Sensitive-Token -----BEGIN PRIVATE KEY-----"
)

func checkRedacted(t *testing.T, text string, additional ...string) {
	t.Helper()
	for _, item := range append(strings.Fields(bait), additional...) {
		if item != "" && strings.Contains(text, item) {
			t.Error("sensitive data was logged or persisted")
		}
	}
}

func fakeResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func TestProviderFailuresAreSafeAndActionable(t *testing.T) {
	for _, tc := range []struct {
		kind, action, body, reason, code string
		status                           int
	}{
		{"tencentcloud", "CreateRecord", `{"Response":{"RequestId":"` + requestID + `","Error":{"Code":"OperationDenied.NoPermissionToOperateDomain","Message":"%s"}}}`, "permission_denied", "OperationDenied.NoPermissionToOperateDomain", 200},
		{"cloudflare", "CreateDNSRecord", `{"success":false,"errors":[{"code":10000,"message":"%s"}]}`, "permission_denied", "10000", 403},
		{"alidns", "AddDomainRecord", `{"Code":"Forbidden","RequestId":"123","Message":"%s"}`, "permission_denied", "", 403},
		{"dynadot", "AddDNS", `{"code":4711,"message":"%s"}`, "provider_rejected", "4711", 200},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			buf := captureDiagnostics(t)
			old := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = old })
			order := store.Certificate{ID: 904, Attempt: 8, Staging: true, Kind: "fixed", Method: "dns-01", Domains: []string{"web.example.org"}}
			repo := providerStore{&testStore{stage: true}, tc.kind}
			hub := &mockHub{}
			w := newIssuer(repo, hub)
			w.ca = mockACME(t, order)
			var auth, txt string
			http.DefaultTransport = transportFunc(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, "/zones") {
					return fakeResponse(200, `{"success":true,"result":[{"id":"zone","name":"example.org"}]}`), nil
				}
				if req.Header.Get("X-Acs-Action") == "DescribeDomains" {
					return fakeResponse(200, `{"Domains":{"Domain":[{"DomainName":"example.org"}]}}`), nil
				}
				auth = req.Header.Get("Authorization")
				if tc.kind == "tencentcloud" {
					var wire struct{ Value string }
					if json.NewDecoder(req.Body).Decode(&wire) != nil || wire.Value == "" {
						t.Error("expected challenge value")
					}
					txt = wire.Value
				}
				resp := fakeResponse(tc.status, fmt.Sprintf(tc.body, bait+" "+txt))
				resp.Header.Set("X-Request-ID", "unsafe-token")
				return resp, nil
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			w.process(ctx, order)
			checkRedacted(t, buf.String()+repo.failure, auth, txt, "unsafe-token")
			e := event(t, buf, "certificate.dns.append_failed")
			for key, want := range map[string]any{
				"cert_id": float64(904), "attempt": float64(8), "method": "dns-01", "staging": true,
				"record": "_acme-challenge.web.example.org", "record_type": "TXT", "zone": "example.org",
				"provider": tc.kind, "action": tc.action, "http_status": float64(tc.status), "reason": tc.reason,
			} {
				if e[key] != want {
					t.Errorf("field %s: got %v, want %v", key, e[key], want)
				}
			}
			if tc.code != "" && e["remote_code"] != tc.code {
				t.Error("missing safe remote error code")
			}
			if tc.kind == "tencentcloud" && e["request_id"] != requestID {
				t.Error("missing DNSPod request ID")
			}
			if !strings.Contains(repo.failure, tc.reason) || !strings.Contains(repo.failure, tc.code) || strings.Contains(repo.failure, requestID) || hub.notified != 0 {
				t.Errorf("missing safe user-visible explanation or incorrect publication: %s", repo.failure)
			}
			event(t, buf, "certificate.order.failed")
		})
	}
}

func TestDNSPodRejectionAndRedirect(t *testing.T) {
	buf := captureDiagnostics(t)
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	p := &dnsPod{key: "test-key", secret: "test-secret"}
	for _, test := range []struct {
		status       int
		body, reason string
	}{
		{200, `{"Response":{"RequestId":"test-key","Error":{"Code":"AuthFailure.test-secret","Message":"test-secret"}}}`, "provider_rejected"},
		{200, `{"Response":{}}`, "missing_record_id"},
		{200, `invalid test-secret`, "invalid_response"},
		{307, `test-secret`, "http_error"},
		{429, `test-secret`, "rate_limit"},
	} {
		calls := 0
		http.DefaultTransport = transportFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.URL.String() != "https://dnspod.tencentcloudapi.com" || req.Method != "POST" {
				t.Fatal("unexpected DNS endpoint")
			}
			resp := fakeResponse(test.status, test.body)
			resp.Header.Set("Location", "https://other.invalid/?Token=Sensitive-Token")
			return resp, nil
		})
		_, err := p.AppendRecords(t.Context(), "example.org.", []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "test-secret"}})
		d := describe(err, "unknown")
		if err == nil || d.reason != test.reason || d.requestID != "" || calls != 1 {
			t.Errorf("unexpected error classification: %#v", d)
		}
		d.fields(logger(t.Context())).Warn("test")
	}
	http.DefaultTransport = transportFunc(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("X-TC-Action") != "DeleteRecord" {
			t.Fatal("unexpected DNSPod action")
		}
		return fakeResponse(200, `{"Response":{"Error":{"Code":"AuthFailure.SignatureFailure","Message":"test-secret"}}}`), nil
	})
	removed, err := p.DeleteRecords(t.Context(), "example.org.", []libdns.Record{dnsPodTXT{zone: "example.org.", id: 123}})
	if len(removed) != 0 || describe(err, "unknown").code != "AuthFailure.SignatureFailure" {
		t.Fatal("DNSPod deletion was incorrectly acknowledged")
	}
	checkRedacted(t, buf.String()+err.Error())
}

type unavailableHub struct{ mockHub }

func (*unavailableHub) PresentHTTP(context.Context, string, string, string) error {
	return errors.New("HTTP-01 入口节点 #42 离线或不支持挑战")
}
func (*unavailableHub) CleanUpHTTP(context.Context, string, string) error { return errors.New(bait) }

func TestHTTPAndACMEDiagnostics(t *testing.T) {
	buf := captureDiagnostics(t)
	ctx := orderContext(t.Context(), store.Certificate{ID: 4, Attempt: 11, Method: "http-01"})
	ch := acme.Challenge{Identifier: acme.Identifier{Value: "web.example.org"}, Token: "Sensitive-Token", KeyAuthorization: bait}
	solver := httpSolver{&unavailableHub{}}
	err := solver.Present(ctx, ch)
	if !strings.Contains(publicError(err), "gateway_offline_or_unsupported") {
		t.Fatal("missing gateway reason")
	}
	cleanupErr := solver.CleanUp(ctx, ch)
	failure := event(t, buf, "certificate.http.present_failed")
	if failure["attempt"] != float64(11) || failure["domain"] != "web.example.org" {
		t.Fatal("missing HTTP-01 context")
	}
	event(t, buf, "certificate.http.cleanup_pending")
	for _, code := range []string{acme.ProblemTypeUnauthorized, bait} {
		problem := acme.Problem{Type: code, Detail: bait, Status: 403}
		d := describe(problem, "other")
		if d.status != 403 || (code == acme.ProblemTypeUnauthorized && d.code != "unauthorized") {
			t.Fatal("unknown ACME classification")
		}
		d.fields(logger(ctx)).Warn("test")
		checkRedacted(t, buf.String()+publicError(problem)+publicError(err)+publicError(cleanupErr), ch.Token)
	}
}
