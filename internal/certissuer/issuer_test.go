package certissuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3/acme"

	"homelab-gateway/internal/store"
)

type testStore struct {
	store.CertificateRepository
	account, chain, key []byte
	expiry              time.Time
	failure             string
	saveErr             error
	stage               bool
	resolved            []string
}

func (r *testStore) IsStaging() bool { return r.stage }
func (r *testStore) AccountKey(_ context.Context, der []byte) ([]byte, error) {
	if r.account == nil {
		r.account = bytes.Clone(der)
	}
	return bytes.Clone(r.account), nil
}
func (r *testStore) CompleteOrder(_ context.Context, _ store.Certificate, chain, key []byte, expiry time.Time) error {
	if r.saveErr != nil {
		return r.saveErr
	}
	r.chain, r.key, r.expiry = bytes.Clone(chain), bytes.Clone(key), expiry
	return nil
}
func (r *testStore) FailOrder(_ context.Context, _ store.Certificate, message string) error {
	r.failure = message
	return nil
}
func (r *testStore) ResolveDNS(_ context.Context, owner string) (store.DNSZone, store.DNSProvider, error) {
	r.resolved = append(r.resolved, owner)
	zone := "example.org"
	if strings.HasSuffix(owner, ".lab.example.org") {
		zone = "lab.example.org"
	} else if owner == "_acme-challenge.delegated.example.org" {
		zone = owner
	}
	return store.DNSZone{Domain: zone}, store.DNSProvider{Kind: "mock"}, nil
}

type mockDNS struct {
	values map[string][]string
	peak   int
}

func (m *mockDNS) AppendRecords(_ context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	rr := records[0].RR()
	name := libdns.AbsoluteName(rr.Name, zone)
	m.values[name] = append(m.values[name], rr.Data)
	m.peak = max(m.peak, len(m.values[name]))
	return records, nil
}
func (m *mockDNS) DeleteRecords(_ context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	rr := records[0].RR()
	name := libdns.AbsoluteName(rr.Name, zone)
	m.values[name] = slices.DeleteFunc(m.values[name], func(x string) bool { return x == rr.Data })
	return records, nil
}

type mockHub struct {
	active              map[string]string
	presented, notified int
}

func (h *mockHub) PresentHTTP(_ context.Context, domain, token, auth string) error {
	if !strings.HasPrefix(auth, token+".") {
		return errors.New("bad challenge")
	}
	h.active[domain+"/"+token] = auth
	h.presented++
	return nil
}
func (h *mockHub) CleanUpHTTP(_ context.Context, domain, token string) error {
	delete(h.active, domain+"/"+token)
	return nil
}
func (h *mockHub) NotifyAndWait(context.Context) error { h.notified++; return nil }

// A loopback-only ACME server. Exercise acmez's real order, challenge, CSR
// and PEM chain exchange. No Let's Encrypt or DNS credentials are required.
func mockACME(t *testing.T, order store.Certificate) *acme.Client {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", rand.Text())
		w.Header().Set("Content-Type", "application/json")
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	base := server.URL
	send := func(w http.ResponseWriter, value any) {
		if err := json.NewEncoder(w).Encode(value); err != nil {
			t.Error(err)
		}
	}
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		send(w, map[string]string{"newNonce": base + "/nonce", "newAccount": base + "/account", "newOrder": base + "/order"})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", base+"/account/1")
		send(w, map[string]string{"status": "valid"})
	})
	var authorizations []string
	for i, d := range order.Domains {
		path := fmt.Sprintf("/authz/%d", i)
		challenge := fmt.Sprintf("/challenge/%d", i)
		authorizations = append(authorizations, base+path)
		var verified atomic.Bool
		token := rand.Text()
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			status := "pending"
			if verified.Load() {
				status = "valid"
			}
			send(w, map[string]any{
				"status": status, "wildcard": strings.HasPrefix(d, "*."),
				"identifier": map[string]string{"type": "dns", "value": strings.TrimPrefix(d, "*.")},
				"challenges": []map[string]string{
					{"type": "tls-alpn-01", "url": base + "/unexpected", "token": token, "status": "pending"},
					{"type": order.Method, "url": base + challenge, "token": token, "status": status},
				},
			})
		})
		mux.HandleFunc(challenge, func(w http.ResponseWriter, r *http.Request) {
			verified.Store(true)
			send(w, map[string]string{"status": "processing"})
		})
	}
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", base+"/order/1")
		send(w, map[string]any{"status": "pending", "authorizations": authorizations, "finalize": base + "/finalize"})
	})
	var chain atomic.Value
	mux.HandleFunc("/finalize", func(w http.ResponseWriter, r *http.Request) {
		var jws struct{ Payload string }
		var request struct{ CSR string }
		if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
			t.Error(err)
			return
		}
		payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil || json.Unmarshal(payload, &request) != nil {
			t.Error("invalid JWS")
			return
		}
		der, err := base64.RawURLEncoding.DecodeString(request.CSR)
		if err != nil {
			t.Error(err)
			return
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil {
			t.Error("invalid CSR")
			return
		}
		if !slices.Equal(csr.DNSNames, order.Domains) {
			t.Errorf("unexpected SANs %v", csr.DNSNames)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1234), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour)}
		signed, err := x509.CreateCertificate(rand.Reader, leaf, leaf, csr.PublicKey, signer)
		if err != nil {
			t.Error(err)
			return
		}
		chain.Store(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signed}))
		send(w, map[string]string{"status": "valid", "certificate": base + "/cert"})
	})
	mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(chain.Load().([]byte))
	})
	return &acme.Client{Directory: base + "/directory", HTTPClient: server.Client(), PollInterval: time.Millisecond}
}

func TestMockACMEIssuanceAndRenewal(t *testing.T) {
	for _, order := range []store.Certificate{
		{ID: 2, Method: "dns-01", Kind: "wildcard", Domains: []string{"example.org", "*.example.org", "host.lab.example.org"}, Staging: true},
		{ID: 3, Method: "http-01", Kind: "fixed", Domains: []string{"example.org", "www.example.org"}, Staging: true},
	} {
		t.Run(order.Method, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			repo := &testStore{stage: true}
			hub := &mockHub{active: map[string]string{}}
			const owner = "_acme-challenge.example.org."
			dns := &mockDNS{values: map[string][]string{owner: {"unrelated"}}}
			var account, previous []byte
			for attempt := 1; attempt <= 2; attempt++ {
				w := newIssuer(repo, hub)
				if w.ca.Directory != stagingDirectory {
					t.Fatal("wrong CA environment")
				}
				w.ca = mockACME(t, order)
				w.provider = func(store.DNSProvider) dnsRecords { return dns }
				var lookups atomic.Int32
				w.dns = txtResolver{
					servers: func(_ context.Context, zone string) []string { return []string{zone} },
					query: func(_ context.Context, zone, name string) ([]string, bool) {
						lookups.Add(1)
						if name == owner && zone != "example.org." || name != owner && zone != "lab.example.org." {
							t.Errorf("wrong authority for %s: %s", name, zone)
						}
						return dns.values[name], true
					},
				}
				w.process(ctx, order)
				if repo.failure != "" || hub.notified != attempt {
					t.Fatalf("order %d failed: %s", attempt, repo.failure)
				}
				pair, err := tls.X509KeyPair(repo.chain, repo.key)
				if err != nil || !pair.Leaf.NotAfter.Equal(repo.expiry) {
					t.Fatal("invalid key pair or expiry", err)
				}
				if attempt == 2 && (!bytes.Equal(account, repo.account) || bytes.Equal(previous, repo.key)) {
					t.Fatal("account should persist but leaf key must rotate")
				}
				account, previous = bytes.Clone(repo.account), bytes.Clone(repo.key)
				if !slices.Equal(dns.values[owner], []string{"unrelated"}) || len(dns.values["_acme-challenge.host.lab.example.org."]) != 0 || len(hub.active) > 0 {
					t.Fatal("cleanup changed unrelated records or left a challenge behind")
				}
				if order.Method == "dns-01" && (hub.presented != 0 || dns.peak != 3 || len(repo.resolved) != attempt*3) {
					t.Fatal("expected per-name DNS writes for apex, wildcard and delegated zone")
				}
				if order.Method == "dns-01" && lookups.Load() != 2 {
					t.Fatal("expected one TXT lookup per distinct owner per order")
				}
				if order.Method == "http-01" && (hub.presented != attempt*2 || len(repo.resolved) > 0) {
					t.Fatal("unexpected HTTP or DNS operation")
				}
			}
		})
	}
}

func TestRejectWrongACMEEnvironmentOrMethod(t *testing.T) {
	repo := &testStore{}
	hub := &mockHub{}
	w := newIssuer(repo, hub)
	if w.ca.Directory != productionDirectory {
		t.Fatal("wrong production endpoint")
	}
	w.ca.HTTPClient.Transport = transportFunc(func(req *http.Request) (*http.Response, error) {
		t.Error("an invalid job must not contact the CA")
		return nil, errors.New("blocked")
	})
	for _, order := range []store.Certificate{
		{Kind: "wildcard", Method: "http-01"}, {Kind: "fixed", Method: "dns-01", Staging: true},
	} {
		repo.failure = ""
		w.process(t.Context(), order)
		if repo.failure == "" || len(repo.account) != 0 || hub.notified != 0 {
			t.Fatal("unexpected ACME order")
		}
	}
	if strings.Contains(publicError(errors.New("sensitive material")), "sensitive") {
		t.Fatal("upstream error leaked")
	}
}

func TestFailedOrSupersededOrderMustNotPublish(t *testing.T) {
	order := store.Certificate{ID: 1, Kind: "fixed", Method: "http-01", Domains: []string{"example.org"}}
	for _, err := range []error{sql.ErrNoRows, errors.New("untrusted storage detail")} {
		repo := &testStore{saveErr: err}
		hub := &mockHub{active: make(map[string]string)}
		w := newIssuer(repo, hub)
		w.ca = mockACME(t, order)
		w.process(t.Context(), order)
		if hub.notified != 0 || hub.presented != 1 || len(hub.active) != 0 {
			t.Fatal("unexpected HTTP or credential publication")
		}
		if (repo.failure == "") != errors.Is(err, sql.ErrNoRows) || strings.Contains(repo.failure, "untrusted") {
			t.Fatal("unsafe or missing error report", repo.failure)
		}
	}
}
