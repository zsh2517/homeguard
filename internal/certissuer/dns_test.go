package certissuer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mholt/acmez/v3/acme"

	"homelab-gateway/internal/store"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (fn transportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func systemOnly(lookup func(context.Context, string) ([]string, error)) txtResolver {
	return txtResolver{servers: func(context.Context, string) []string { return nil }, system: lookup}
}

type providerStore struct {
	*testStore
	kind string
}

func (s providerStore) ResolveDNS(ctx context.Context, name string) (store.DNSZone, store.DNSProvider, error) {
	zone, _, _ := s.testStore.ResolveDNS(ctx, name)
	return zone, store.DNSProvider{Kind: s.kind, AccessKey: "test-key", Secret: "test-secret"}, nil
}

// Intercept the concrete adapters beneath libdns. Neither these tests nor the
// mock ACME orders need access to any DNS account or to the public Internet.
func TestProviderWireFormats(t *testing.T) {
	for _, kind := range []string{"cloudflare", "alidns", "tencentcloud", "dynadot"} {
		t.Run(kind, func(t *testing.T) {
			buf := captureDiagnostics(t)
			ctx := orderContext(t.Context(), store.Certificate{ID: 8, Attempt: 2, Method: "dns-01", Domains: []string{"web.example.org"}})
			provider := providerStore{&testStore{}, kind}
			s := dnsSolver{issuer: newIssuer(provider, nil), writes: map[string]dnsWrite{}}
			ch := acme.Challenge{Identifier: acme.Identifier{Type: "dns", Value: "web.example.org"}, KeyAuthorization: "token.opaque"}
			want := ch.DNS01KeyAuthorization()
			var appended, removed int
			old := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = old })
			http.DefaultTransport = transportFunc(func(req *http.Request) (*http.Response, error) {
				var body []byte
				if req.Body != nil {
					body, _ = io.ReadAll(req.Body)
					req.Body.Close()
				}
				if req.URL.Scheme != "https" || req.Header.Get("Authorization") == "" {
					t.Fatal("missing HTTPS or API credentials")
				}
				var response string
				switch req.URL.Hostname() {
				case "api.cloudflare.com":
					if kind != "cloudflare" || req.Header.Get("Authorization") != "Bearer test-secret" {
						t.Fatal("invalid Cloudflare token")
					}
					saved := fmt.Sprintf(`{"id":"mine","type":"TXT","name":"_acme-challenge.web.example.org","content":"%s"}`, want)
					switch {
					case strings.HasSuffix(req.URL.Path, "/zones"):
						response = `{"success":true,"result":[{"id":"zone","name":"example.org"}]}`
					case req.Method == "POST":
						if !strings.Contains(string(body), want) || !strings.Contains(string(body), `"name":"_acme-challenge.web"`) || !strings.HasSuffix(req.URL.Path, "/zone/dns_records") {
							t.Error("unexpected Cloudflare payload", string(body))
						}
						appended++
						response = `{"success":true,"result":` + saved + `}`
					case req.Method == "GET":
						if req.URL.Query().Get("name") != "_acme-challenge.web.example.org" || req.URL.Query().Get("content.contains") != want {
							t.Fatal("wrong Cloudflare TXT lookup")
						}
						response = `{"success":true,"result":[{"id":"keep","content":"other"},` + saved + `]}`
					case req.Method == "DELETE" && strings.HasSuffix(req.URL.Path, "/mine"):
						removed++
						response = `{"success":true,"result":{"id":"mine"}}`
					}
				case "alidns.aliyuncs.com":
					if kind != "alidns" {
						t.Fatal("wrong provider")
					}
					form, _ := url.ParseQuery(string(body))
					switch req.Header.Get("X-Acs-Action") {
					case "DescribeDomains":
						response = `{"Domains":{"Domain":[{"DomainName":"example.org"}]}}`
					case "AddDomainRecord":
						if form.Get("RR") != "_acme-challenge.web" || form.Get("Value") != want || form.Get("Type") != "TXT" {
							t.Error("unexpected AliDNS payload", form)
						}
						appended++
						response = `{"RecordId":"123"}`
					case "DeleteDomainRecord":
						if form.Get("RecordId") != "123" {
							t.Error("wrong record ID", form)
						}
						removed++
						response = `{"RecordId":"123"}`
					}
				case "dnspod.tencentcloudapi.com":
					if kind != "tencentcloud" {
						t.Fatal("wrong provider")
					}
					switch req.Header.Get("X-Tc-Action") {
					case "CreateRecord":
						if !strings.Contains(string(body), want) || !strings.Contains(string(body), "_acme-challenge.web") ||
							!strings.Contains(string(body), `"RecordLine":"默认"`) || !strings.Contains(string(body), `"TTL":600`) ||
							!strings.HasPrefix(req.Header.Get("Authorization"), "TC3-HMAC-SHA256 ") || req.Header.Get("X-TC-Version") != "2021-03-23" {
							t.Error("unexpected DNSPod request")
						}
						appended++
						response = `{"Response":{"RecordId":123,"RequestId":"` + requestID + `"}}`
					case "DeleteRecord":
						if !strings.Contains(string(body), `"RecordId":123`) {
							t.Error("wrong DNSPod record ID", string(body))
						}
						removed++
						response = `{"Response":{}}`
					}
				case "api.dynadot.com":
					if kind != "dynadot" || req.URL.Path != "/restful/v2/domains/example.org/records" || req.Header.Get("Authorization") != "Bearer test-key" {
						t.Fatal("wrong Dynadot API request")
					}
					mac := hmac.New(sha256.New, []byte("test-secret"))
					fmt.Fprintf(mac, "test-key\n%s\n\n%s", req.URL.Path, body)
					if req.Header.Get("X-Signature") != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
						t.Error("incorrect signature")
					}
					var change struct {
						Rows   []map[string]string `json:"dns_sub_list"`
						Append bool                `json:"add_dns_to_current_setting"`
					}
					if json.Unmarshal(body, &change) != nil || len(change.Rows) != 1 ||
						change.Rows[0]["sub_host"] != "_acme-challenge.web" || change.Rows[0]["record_value1"] != want || change.Rows[0]["record_type"] != "txt" {
						t.Fatal("unexpected Dynadot payload", string(body))
					}
					if req.Method == "POST" && change.Append {
						appended++
					} else if req.Method == "DELETE" && !change.Append {
						removed++
					} else {
						t.Fatal("unsafe Dynadot operation")
					}
					response = `{"code":200,"message":"Success"}`
				}
				if response == "" {
					t.Fatalf("unexpected API call %s %s", req.Method, req.URL)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
			})
			if err := s.Present(ctx, ch); err != nil {
				t.Fatal(err)
			}
			s.dns = systemOnly(func(context.Context, string) ([]string, error) { return []string{want}, nil })
			if err := s.Wait(ctx, ch); err != nil {
				t.Fatal(err)
			}
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			if err := s.CleanUp(canceled, ch); err != nil {
				t.Fatal(err)
			}
			if err := s.CleanUp(t.Context(), ch); err != nil {
				t.Fatal(err)
			}
			if appended != 1 || removed != 1 || len(provider.resolved) != 1 {
				t.Fatalf("unexpected append/remove/resolve counts %d/%d/%d", appended, removed, len(provider.resolved))
			}
			for _, stage := range []string{"resolved", "append_verified", "wait", "propagated", "cleanup", "cleaned"} {
				entry := event(t, buf, "certificate.dns."+stage)
				if entry["provider"] != kind || entry["cert_id"] != float64(8) || entry["attempt"] != float64(2) {
					t.Errorf("lost context at %s", stage)
				}
			}
			checkRedacted(t, buf.String(), ch.KeyAuthorization, want)
		})
	}
}

func TestDNSFailureDoesNotDeleteOrLeakSecrets(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	var requests int
	http.DefaultTransport = transportFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		return nil, errors.New("test-secret must never appear")
	})
	s := dnsSolver{issuer: newIssuer(providerStore{&testStore{}, "dynadot"}, nil), writes: map[string]dnsWrite{}}
	ch := acme.Challenge{Identifier: acme.Identifier{Type: "dns", Value: "web.example.org"}, KeyAuthorization: "token.opaque"}
	err := s.Present(t.Context(), ch)
	if err == nil || strings.Contains(publicError(err), "test-secret") {
		t.Fatal("unsafe provider failure", err)
	}
	if s.CleanUp(t.Context(), ch) != nil || requests != 1 {
		t.Fatal("unexpected cleanup after failed append")
	}
}

func TestDelegatedChallengeApexAndPropagation(t *testing.T) {
	buf := captureDiagnostics(t)
	repo := &testStore{}
	s := dnsSolver{issuer: newIssuer(repo, nil), writes: map[string]dnsWrite{}}
	ch := acme.Challenge{Identifier: acme.Identifier{Type: "dns", Value: "delegated.example.org"}, KeyAuthorization: "token.opaque"}
	const owner = "_acme-challenge.delegated.example.org."
	dns := &mockDNS{values: map[string][]string{owner: {"unrelated"}}}
	s.provider = func(store.DNSProvider) dnsRecords { return dns }
	if err := s.Present(t.Context(), ch); err != nil {
		t.Fatal(err)
	}
	write := s.writes[challengeID(ch)]
	if write.zone != owner || write.record.RR().Name != "@" {
		t.Fatal("delegated owner must be a zone apex")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.dns = systemOnly(func(_ context.Context, name string) ([]string, error) {
		if name != owner {
			t.Errorf("unexpected DNS query %q", name)
		}
		cancel()
		return []string{"unrelated"}, nil
	})
	if s.Wait(ctx, ch) == nil {
		t.Fatal("unrelated TXT value must not satisfy propagation")
	}
	wait := event(t, buf, "certificate.dns.wait_failed")
	if wait["reason"] != "canceled" || wait["last_result"] != "txt_not_visible" {
		t.Fatal("unexpected propagation diagnosis")
	}
	checkRedacted(t, buf.String(), "unrelated", ch.KeyAuthorization, ch.DNS01KeyAuthorization())
	if err := s.CleanUp(ctx, ch); err != nil || len(dns.values[owner]) != 1 || dns.values[owner][0] != "unrelated" {
		t.Fatal("cleanup must keep unrelated records", err)
	}
}
