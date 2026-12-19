package store

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"
)

func TestCertificateNamesAndRules(t *testing.T) {
	domains := []string{"*.example.com", "shop.test"}
	for host, want := range map[string]bool{"example.com": false, "A.EXAMPLE.COM.": true, "deep.a.example.com": false, ".example.com": false, "*.example.com": false, "myexample.com": false, "shop.test": true, "127.0.0.1": false} {
		if CertificateCovers(domains, host) != want {
			t.Errorf("incorrect certificate coverage for %q", host)
		}
	}
	zones := []DNSZone{{ID: 1, Domain: "foo.test"}, {ID: 2, Domain: "dev.foo.test"}, {ID: 3, Domain: "_acme-challenge.foo.test"}}
	for host, want := range map[string]int64{
		"foo.test": 1, "*.FOO.test.": 1, "dev.foo.test": 2, "_acme-challenge.sub.dev.foo.test.": 2,
		"_acme-challenge.foo.test.": 3, "mydev.foo.test": 1, "myfoo.test": 0,
	} {
		got, ok := MatchZone(zones, host)
		if ok != (want != 0) || got.ID != want {
			t.Errorf("zone match for %q: %v", host, got)
		}
	}
	for _, tc := range []Certificate{
		{Kind: "wildcard", Method: "http-01", Domains: domains},
		{Kind: "fixed", Method: "dns-01", Domains: domains},
		{Kind: "fixed", Method: "http-01", Domains: []string{"example.com", "EXAMPLE.COM."}},
		{Kind: "wildcard", Method: "dns-01", Domains: []string{"foo.*.example.com"}},
		{Kind: "fixed", Method: "dns-01", Domains: []string{"https://www.example.com"}},
		{Kind: "fixed", Method: "dns-01", Domains: []string{"127.0.0.1"}},
		{Kind: "fixed", Method: "dns-01", Domains: []string{"www.example.com"}, NodeIDs: []int64{1}},
	} {
		tc.Name = "sample"
		if err := normalizeCertificate(&tc); !errors.Is(err, ErrBadInput) {
			t.Errorf("invalid request accepted: %+v", tc)
		}
	}
	const day = 24 * time.Hour
	now := time.Now()
	if !renewalTime(now, now.Add(90*day)).Equal(now.Add(60*day)) || !renewalTime(now, now.Add(6*day)).Equal(now.Add(4*day)) {
		t.Fatal("renewal must leave time before expiry and avoid immediate retry")
	}
}

func testIssuerKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

func mockCertificate(t *testing.T, names []string) ([]byte, []byte, time.Time) {
	t.Helper()
	key, der := testIssuerKey(t)
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), template.NotAfter
}

func TestCertificateLifecycle(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires an isolated migrated database without an active controller")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("pgx", dsn)
	check(err)
	defer db.Close()
	ctx := t.Context()
	key := []byte("0123456789abcdef0123456789abcdef")
	if _, err = NewCertificateStore(ctx, db, key[:16], true); err == nil {
		t.Fatal("accepted a short key")
	}
	repo, err := NewCertificateStore(ctx, db, key, true)
	check(err)
	if _, err = NewCertificateStore(ctx, db, bytes.Repeat([]byte("x"), 32), false); err == nil {
		t.Fatal("accepted a different key")
	}
	prod, err := NewCertificateStore(ctx, db, key, false)
	check(err)
	_, der := testIssuerKey(t)
	saved, err := repo.AccountKey(ctx, der)
	check(err)
	_, other := testIssuerKey(t)
	reused, err := repo.AccountKey(ctx, other)
	check(err)
	prodKey, err := prod.AccountKey(ctx, other)
	check(err)
	if !bytes.Equal(saved, reused) || bytes.Equal(prodKey, saved) {
		t.Fatal("ACME key not stable and environment-specific")
	}
	sealed := repo.seal("test", 1, der)
	if bytes.Equal(sealed, repo.seal("test", 1, der)) {
		t.Fatal("nonce reuse")
	}
	if _, err = repo.open("test", 2, sealed); err == nil {
		t.Fatal("replayed value on different row")
	}
	if _, err = repo.open("other", 1, sealed); err == nil {
		t.Fatal("replayed value as different secret")
	}
	if _, err = repo.open("test", 1, sealed[:1]); err == nil {
		t.Fatal("truncated ciphertext decrypted")
	}
	tag := fmt.Sprintf("acme-%d", time.Now().UnixNano())
	base := tag + ".test"
	for _, kind := range []string{"cloudflare", "alidns", "tencentcloud", "dynadot"} {
		p := DNSProvider{Name: tag + kind, Kind: kind, Secret: "secret-fixture-" + kind}
		if kind != "cloudflare" {
			p.AccessKey = "account-" + kind
		}
		if kind == "dynadot" {
			for _, bad := range []DNSProvider{
				{Name: tag, Kind: kind},
				{Name: tag, Kind: kind, AccessKey: p.AccessKey},
				{Name: tag, Kind: kind, Secret: p.Secret},
			} {
				if _, err = repo.SaveProvider(ctx, bad); !errors.Is(err, ErrBadInput) {
					t.Fatalf("accepted an incomplete Dynadot key pair: %v", err)
				}
			}
		}
		id, err := repo.SaveProvider(ctx, p)
		check(err)
		p.ID = id
		wantKey, want := p.AccessKey, p.Secret
		defer repo.DeleteProvider(ctx, id)
		domain := kind + "." + base
		if kind == "cloudflare" {
			domain = base
		}
		zid, err := repo.SaveZone(ctx, DNSZone{Domain: domain, ProviderID: id})
		check(err)
		defer repo.DeleteZone(ctx, zid)
		if err = repo.DeleteProvider(ctx, id); !errors.Is(err, ErrBadInput) {
			t.Fatalf("deleted provider with live zones: %v", err)
		}
		p.Secret = ""
		if kind == "dynadot" {
			if _, err = repo.SaveProvider(ctx, p); !errors.Is(err, ErrBadInput) {
				t.Fatalf("replaced only Dynadot API Key: %v", err)
			}
			p.AccessKey, p.Secret = "", "just-a-secret"
			if _, err = repo.SaveProvider(ctx, p); !errors.Is(err, ErrBadInput) {
				t.Fatalf("replaced only Dynadot API Secret: %v", err)
			}
			p.Secret = ""
		}
		p.Name += " edited"
		_, err = repo.SaveProvider(ctx, p)
		check(err)
		zone, active, err := repo.ResolveDNS(ctx, "_acme-challenge.nas."+domain+".")
		check(err)
		if zone.ID != zid || active.Secret != want || active.Name != p.Name || active.AccessKey != wantKey {
			t.Fatal("lost selected credential or picked parent zone")
		}
		providerJSON, err := json.Marshal(active)
		check(err)
		if bytes.Contains(providerJSON, []byte(want)) || (kind == "dynadot" && bytes.Contains(providerJSON, []byte(wantKey))) {
			t.Fatal("provider secret serialized")
		}
		var ak string
		var ciphertext []byte
		check(db.QueryRowContext(ctx, "SELECT access_key,secret_cipher FROM dns_providers WHERE id=$1", id).Scan(&ak, &ciphertext))
		if ak != p.AccessKey || bytes.Contains(ciphertext, []byte(want)) {
			t.Fatal("unexpected stored credentials")
		}
		if kind == "dynadot" {
			if ak != "" || bytes.Contains(ciphertext, []byte(wantKey)) {
				t.Fatal("plaintext Dynadot API Key in database")
			}
			p.AccessKey, p.Secret = "rotated-bearer", "rotated-secret"
			_, err = repo.SaveProvider(ctx, p)
			check(err)
			_, rotated, err := repo.ResolveDNS(ctx, domain)
			check(err)
			if rotated.AccessKey != p.AccessKey || rotated.Secret != p.Secret {
				t.Fatal("failed to replace the Dynadot key pair")
			}
			check(db.QueryRowContext(ctx, "SELECT access_key,secret_cipher FROM dns_providers WHERE id=$1", id).Scan(&ak, &ciphertext))
			if ak != "" || bytes.Contains(ciphertext, []byte(p.AccessKey)) || bytes.Contains(ciphertext, []byte(p.Secret)) {
				t.Fatal("plaintext Dynadot credentials after rotation")
			}
		}
	}
	providers, err := repo.Providers(ctx)
	check(err)
	for _, p := range providers {
		if p.Secret != "" || (p.Kind == "dynadot" && p.AccessKey != "") {
			t.Fatal("provider listing returned a secret")
		}
	}
	if _, _, err = repo.ResolveDNS(ctx, "unrelated"+base); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("matched unrelated zone")
	}

	s := Store{DB: db, Certificates: repo}
	edge, _, err := s.CreateNode(ctx, tag)
	check(err)
	defer s.DeleteNode(ctx, edge.ID)
	primary, alias := "www."+base, "extra."+base
	site := Site{Name: tag, PublicURL: "https://" + primary, Aliases: []string{"https://" + alias, "https://deep." + alias},
		UpstreamURL: "http://localhost", Policy: "public", Enabled: true, NodeIDs: []int64{1, edge.ID}}
	saveSite := func() {
		t.Helper()
		check(site.Normalize("control.test"))
		site, err = s.SaveSite(ctx, site)
		check(err)
	}
	saveSite()
	defer s.DeleteSite(ctx, site.ID)
	expect := func(node, id int64, hosts ...string) {
		t.Helper()
		items, err := repo.NodeCertificates(ctx, node)
		check(err)
		if id == 0 && len(items) == 0 {
			return
		}
		if len(items) != 1 || items[0].ID != id || !slices.Equal(items[0].Hosts, hosts) || len(items[0].Key) == 0 || len(items[0].Chain) == 0 {
			t.Fatalf("wrong node key selection, node=%d want=%d got %d items", node, id, len(items))
		}
	}
	binding := SiteHTTPS{SiteID: site.ID, ForceHTTPS: true}
	expectBinding := func(current int64, forced bool, pending int64, pendingForce bool) {
		t.Helper()
		bindings, err := repo.SiteBindings(ctx)
		check(err)
		want := SiteHTTPS{SiteID: site.ID, CertificateID: current, ForceHTTPS: forced, PendingCertificateID: pending, PendingForceHTTPS: pendingForce}
		if !slices.Equal(bindings, []SiteHTTPS{want}) {
			t.Fatalf("got HTTPS settings %v, want %v", bindings, want)
		}
	}
	for _, main := range []bool{true, false} {
		site.PublicURL, site.Aliases[0] = "https://"+primary, "http://"+alias
		if main {
			site.PublicURL, site.Aliases[0] = "http://"+primary, "https://"+alias
		}
		saveSite()
		if err = repo.BindSite(ctx, binding); !errors.Is(err, ErrBadInput) {
			t.Fatalf("enabled forced redirects with an HTTP origin: %v", err)
		}
		draft := Certificate{Name: tag, Kind: "fixed", Method: "dns-01", Domains: []string{primary}}
		if _, err = repo.CreateCertificate(ctx, draft, &binding); !errors.Is(err, ErrBadInput) {
			t.Fatalf("scheduled forced redirects with an HTTP origin: %v", err)
		}
	}
	site.PublicURL, site.Aliases[0] = "https://"+primary, "https://"+alias
	saveSite()
	rejectOrigin := func(main, extra string) {
		t.Helper()
		edit := site
		edit.PublicURL = main
		edit.Aliases = []string{extra}
		check(edit.Normalize("control.test"))
		if _, err = s.SaveSite(ctx, edit); !errors.Is(err, ErrBadInput) {
			t.Fatalf("allowed incompatible origins %s, %s: %v", main, extra, err)
		}
	}
	check(repo.BindSite(ctx, binding))
	rejectOrigin("http://"+primary, "https://"+alias)
	rejectOrigin("https://"+primary, "http://"+alias)
	forced, err := repo.ForcedSites(ctx, edge.ID)
	check(err)
	if !slices.Equal(forced, []int64{site.ID}) {
		t.Fatal("independent redirect missing")
	}
	fixed := Certificate{Name: tag, Kind: "fixed", Method: "http-01", Domains: []string{alias}}
	if _, err = repo.CreateCertificate(ctx, fixed, &binding); !errors.Is(err, ErrBadInput) {
		t.Fatalf("allowed alias-only quick issue: %v", err)
	}
	fixed.Domains = []string{primary, "missing." + base}
	if _, err = repo.CreateCertificate(ctx, fixed, nil); !errors.Is(err, ErrBadInput) {
		t.Fatalf("allowed unassigned HTTP-01: %v", err)
	}
	fixed.Domains = []string{primary, alias}
	fixedID, err := repo.CreateCertificate(ctx, fixed, &binding)
	check(err)
	expectBinding(0, true, fixedID, true)
	expect(1, 0)
	if _, err = prod.ClaimOrder(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("production worker picked up a staging order: %v", err)
	}
	order, err := repo.ClaimOrder(ctx)
	check(err)
	if order.ID != fixedID || order.Attempt != 1 {
		t.Fatalf("wrong order: %+v", order)
	}
	if _, err = repo.ClaimOrder(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("duplicate claim")
	}
	_, err = db.ExecContext(ctx, "UPDATE certificates SET next_attempt=now()-interval '1 minute' WHERE id=$1", fixedID)
	check(err)
	recovered, err := repo.ClaimOrder(ctx)
	check(err)
	if err = repo.FailOrder(ctx, order, "stale"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("stale attempt changed recovered job")
	}
	chain, private, expiry := mockCertificate(t, fixed.Domains)
	check(repo.CompleteOrder(ctx, recovered, chain, private, expiry))
	expectBinding(fixedID, true, 0, false)
	expect(1, fixedID, alias, primary)
	expect(edge.ID, fixedID, alias, primary)
	if items, err := prod.NodeCertificates(ctx, edge.ID); err != nil || len(items) != 0 {
		t.Fatalf("staging certificate delivered in production: %v", err)
	}
	var dbChain, dbKey, dbAccount []byte
	check(db.QueryRowContext(ctx, `SELECT c.chain_cipher,c.key_cipher,a.key_cipher FROM certificates c JOIN acme_accounts a ON a.staging=c.staging WHERE c.id=$1`, fixedID).Scan(&dbChain, &dbKey, &dbAccount))
	if bytes.Contains(dbChain, chain) || bytes.Contains(dbKey, private) || bytes.Contains(dbAccount, saved) {
		t.Fatal("plaintext secret in database")
	}
	check(repo.RetryCertificate(ctx, fixedID))
	renewal, err := repo.ClaimOrder(ctx)
	check(err)
	check(repo.FailOrder(ctx, renewal, "mock renewal failure"))
	expect(edge.ID, fixedID, alias, primary)
	if _, err = repo.ClaimOrder(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("failed order immediately retried")
	}
	if err = repo.SetCertificateNodes(ctx, fixedID, nil); !errors.Is(err, ErrBadInput) {
		t.Fatal("allowed explicit grants on fixed certificate")
	}
	if err = repo.DeleteCertificate(ctx, fixedID); !errors.Is(err, ErrBadInput) {
		t.Fatal("deleted active certificate")
	}

	// Issuing a replacement is independent of the currently active certificate
	// and redirect. Only the latest, still-bound request may activate itself.
	quick := func(suffix string, force bool) int64 {
		t.Helper()
		draft := fixed
		draft.Name += suffix
		id, err := repo.CreateCertificate(ctx, draft, &SiteHTTPS{SiteID: site.ID, ForceHTTPS: force})
		check(err)
		return id
	}
	claim := func(id int64) Certificate {
		t.Helper()
		order, err := repo.ClaimOrder(ctx)
		check(err)
		if order.ID != id {
			t.Fatalf("claimed %d, want %d", order.ID, id)
		}
		return order
	}
	abandoned := quick("-cancel", false)
	issuing := claim(abandoned)
	check(repo.BindSite(ctx, SiteHTTPS{SiteID: site.ID, CertificateID: fixedID, ForceHTTPS: true, PendingCertificateID: abandoned}))
	check(repo.CompleteOrder(ctx, issuing, chain, private, expiry))
	expectBinding(fixedID, true, 0, false)
	check(repo.DeleteCertificate(ctx, abandoned))
	first := quick("-first", false)
	issuing = claim(first)
	next := quick("-next", false)
	check(repo.CompleteOrder(ctx, issuing, chain, private, expiry))
	check(repo.DeleteCertificate(ctx, first))
	expectBinding(fixedID, true, next, false)
	check(repo.FailOrder(ctx, claim(next), "mock failure"))
	if err = repo.DeleteCertificate(ctx, next); !errors.Is(err, ErrBadInput) {
		t.Fatal("deleted a pending certificate")
	}
	check(repo.RetryCertificate(ctx, fixedID))
	check(repo.CompleteOrder(ctx, claim(fixedID), chain, private, expiry))
	expectBinding(fixedID, true, next, false)
	expect(edge.ID, fixedID, alias, primary)
	check(repo.RetryCertificate(ctx, next))
	check(repo.CompleteOrder(ctx, claim(next), chain, private, expiry))
	if err = repo.BindSite(ctx, SiteHTTPS{SiteID: site.ID, PendingCertificateID: next}); !errors.Is(err, ErrBadInput) {
		t.Fatalf("stale cancellation replaced a newly activated certificate: %v", err)
	}
	expectBinding(next, false, 0, false)
	expect(edge.ID, next, alias, primary)
	check(repo.DeleteCertificate(ctx, fixedID))
	fixedID = next
	check(repo.BindSite(ctx, SiteHTTPS{SiteID: site.ID}))
	next = quick("-new", true)
	expectBinding(0, false, next, true)
	expect(edge.ID, 0)
	forced, err = repo.ForcedSites(ctx, edge.ID)
	check(err)
	if len(forced) != 0 {
		t.Fatal("redirect activated before first issuance")
	}
	rejectOrigin("http://"+primary, "https://"+alias)
	rejectOrigin("https://"+primary, "http://"+alias)
	rejectOrigin("https://other."+primary, "https://"+alias)
	check(repo.CompleteOrder(ctx, claim(next), chain, private, expiry))
	expectBinding(next, true, 0, false)
	check(repo.DeleteCertificate(ctx, fixedID))
	fixedID = next

	wildcard := Certificate{Name: tag + "wild", Kind: "wildcard", Method: "dns-01", Domains: []string{"*." + base, base}, NodeIDs: []int64{1}}
	wildID, err := repo.CreateCertificate(ctx, wildcard, nil)
	check(err)
	wild, err := repo.ClaimOrder(ctx)
	check(err)
	if err = repo.CompleteOrder(ctx, wild, chain, private, expiry); err == nil {
		t.Fatal("stored wrong SAN certificate")
	}
	chain, private, expiry = mockCertificate(t, wild.Domains)
	check(repo.CompleteOrder(ctx, wild, chain, private, expiry))
	expect(1, fixedID, alias, primary) // Grant alone does not send the wildcard.
	binding.CertificateID = wildID
	check(repo.BindSite(ctx, binding))
	check(repo.DeleteCertificate(ctx, fixedID))
	expect(1, wildID, alias, primary)
	expect(edge.ID, 0)
	check(repo.SetCertificateNodes(ctx, wildID, []int64{edge.ID}))
	expect(1, 0)
	expect(edge.ID, wildID, alias, primary)
	site.NodeIDs = []int64{1}
	saveSite()
	expect(edge.ID, 0)
	site.NodeIDs = []int64{edge.ID}
	site.Enabled = false
	saveSite()
	expect(edge.ID, 0)
	site.Enabled = true
	site.PublicURL = "https://new." + primary
	saveSite()
	expect(edge.ID, 0) // only alias covered
	site.PublicURL = "https://" + primary
	saveSite()
	expect(edge.ID, wildID, alias, primary)
	check(s.DeleteSite(ctx, site.ID))
	expect(edge.ID, 0)
	check(repo.DeleteCertificate(ctx, wildID))
}
