package store

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

type testPKIIdentity struct {
	crt    *x509.Certificate
	key    *ecdsa.PrivateKey
	keyPEM []byte
}

func testPKI(t *testing.T, cn, kind string, signer *testPKIIdentity) testPKIIdentity {
	t.Helper()
	key, der := testIssuerKey(t)
	now := time.Now()
	tpl := &x509.Certificate{
		Subject: pkix.Name{CommonName: cn}, BasicConstraintsValid: true, IsCA: kind == "ca",
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
	}
	switch kind {
	case "ca":
		tpl.KeyUsage = x509.KeyUsageCertSign
	case "client":
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	default:
		tpl.DNSNames = []string{cn}
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if kind == "expired" {
			tpl.NotAfter = now.Add(-time.Minute)
		}
	}
	parent := tpl
	parentKey := key
	if signer != nil {
		parent, parentKey = signer.crt, signer.key
	}
	crtDER, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(crtDER)
	if err != nil {
		t.Fatal(err)
	}
	return testPKIIdentity{crt, key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}
}

func (i testPKIIdentity) pem() []byte { return encodePKIChain([]*x509.Certificate{i.crt}) }

func TestPKIValidateAndComplete(t *testing.T) {
	root := testPKI(t, "Root", "ca", nil)
	intermediate := testPKI(t, "Issuer", "ca", &root)
	wrong := testPKI(t, "Issuer", "ca", &root)
	app := testPKI(t, "iot.example.test", "server", &intermediate)
	expired := testPKI(t, "old.example.test", "expired", &intermediate)
	self := testPKI(t, "self.example.test", "server", nil)
	if !pkiSelfSigned(self.crt) || !pkiSelfSigned(root.crt) || pkiSelfSigned(intermediate.crt) {
		t.Fatal("wrong self-signed classification")
	}
	if _, err := matchPKIKey(app.crt, wrong.keyPEM); !errors.Is(err, ErrBadInput) {
		t.Fatal("accepted mismatched key")
	}
	if _, err := matchPKIKey(app.crt, append(app.keyPEM, wrong.keyPEM...)); !errors.Is(err, ErrBadInput) {
		t.Fatal("accepted multiple keys")
	}
	if _, err := decodePKIChain(append(app.pem(), app.keyPEM...)); !errors.Is(err, ErrBadInput) {
		t.Fatal("read private key into public chain")
	}
	for _, tc := range []struct {
		kind  string
		chain []*x509.Certificate
		ok    bool
	}{
		{"server", []*x509.Certificate{app.crt, intermediate.crt, root.crt}, true},
		{"client", []*x509.Certificate{app.crt}, false},
		{"server", []*x509.Certificate{root.crt}, false},
		{"trust", []*x509.Certificate{self.crt}, true},
		{"ca", []*x509.Certificate{intermediate.crt}, true},
		{"server", []*x509.Certificate{app.crt, wrong.crt}, false},
		{"server", []*x509.Certificate{expired.crt}, false},
		{"ca", []*x509.Certificate{root.crt, root.crt}, false},
	} {
		if err := checkPKIChain(tc.chain, tc.kind); (err == nil) != tc.ok {
			t.Errorf("unexpected result for %s %s: %v", tc.kind, tc.chain[0].Subject, err)
		}
	}
	pool := []pkiIssuer{{Kind: "ca", Cert: wrong.crt}, {Kind: "trust", Cert: root.crt}}
	start := []*x509.Certificate{app.crt}
	if got, problem := resolvePKI(start, pool, "server"); len(got) != 1 || !strings.Contains(problem, "同名") {
		t.Fatal("accepted unrelated issuer", problem)
	}
	pool = append(pool, pkiIssuer{Kind: "ca", Cert: intermediate.crt})
	chain, problem := resolvePKI(start, pool, "server")
	if len(chain) != 3 || problem != "" || !chain[1].Equal(intermediate.crt) || !chain[2].Equal(root.crt) {
		t.Fatalf("wrong chain of %d: %s", len(chain), problem)
	}
	if !bytes.Equal(pkiHandshake(chain), append(app.pem(), intermediate.pem()...)) {
		t.Fatal("incomplete handshake chain")
	}
	var disabled *CertificateStore
	if _, err := disabled.PKIImport(t.Context(), PKIRequest{Kind: "ca", Name: "missing", Chain: root.pem(), Key: root.keyPEM}); !errors.Is(err, ErrBadInput) {
		t.Fatal("accepted write without AES")
	}
	if _, err := disabled.PKIIssue(t.Context(), PKIRequest{Kind: "ca", Name: "missing"}); !errors.Is(err, ErrBadInput) {
		t.Fatal("accepted signing without AES")
	}
}

// Verify the real chains seen at each end. An issuer in the management
// database must not make an unrelated client trust the new root.
func testPKITLS(t *testing.T, server, client NodeCertificate, anchor []byte, name string, serverDepth, clientDepth int) {
	t.Helper()
	srv, err := tls.X509KeyPair(server.Chain, server.Key)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := tls.X509KeyPair(client.Chain, client.Key)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(anchor) {
		t.Fatal("invalid trust anchor")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 2)
	go func() {
		for i := 0; i < 2; i++ {
			raw, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			s := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{srv}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots})
			err = s.HandshakeContext(ctx)
			if err == nil && len(s.ConnectionState().PeerCertificates) != clientDepth {
				err = errors.New("wrong client chain")
			}
			raw.Close()
			done <- err
		}
	}()
	for _, pool := range []*x509.CertPool{x509.NewCertPool(), roots} {
		raw, err := new(net.Dialer).DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		peer := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: name, Certificates: []tls.Certificate{cli}})
		err = peer.HandshakeContext(ctx)
		raw.Close()
		serverErr := <-done
		if pool == roots {
			if err != nil || serverErr != nil || len(peer.ConnectionState().PeerCertificates) != serverDepth {
				t.Fatalf("mTLS failed: server=%v client=%v", serverErr, err)
			}
		} else if err == nil || serverErr == nil {
			t.Fatal("untrusted issuer accepted")
		}
	}
}

func TestPKIStore(t *testing.T) {
	dsn := os.Getenv("GATEWAY_STORE_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires isolated migrated database")
	}
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	reject := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrBadInput) {
			t.Fatalf("expected validation error, got %v", err)
		}
	}
	db, err := sql.Open("pgx", dsn)
	check(err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	aesKey := []byte("0123456789abcdef0123456789abcdef")
	repo, err := NewCertificateStore(ctx, db, aesKey, true)
	check(err)
	tag := fmt.Sprintf("pki-%d", time.Now().UnixNano())
	var clean []int64
	defer func() {
		for i := len(clean) - 1; i >= 0; i-- {
			if err := repo.DeleteCertificate(ctx, clean[i]); err != nil {
				t.Error(err)
			}
		}
	}()
	saved := func(id int64, err error) int64 { t.Helper(); check(err); clean = append(clean, id); return id }
	material := func(id int64, kind string) NodeCertificate {
		t.Helper()
		m, err := repo.PKIMaterial(ctx, 1, id, kind)
		check(err)
		return m
	}
	detail := func(id int64) PKIDetail { t.Helper(); d, err := repo.PKIDetail(ctx, id); check(err); return d }
	rootID := saved(repo.PKIIssue(ctx, PKIRequest{Name: tag + "-root", CommonName: "Private CA", Kind: "ca", Default: true, Days: 30}))
	domain := tag + ".example.test"
	serverID := saved(repo.PKIIssue(ctx, PKIRequest{Name: tag + "-server", CommonName: domain, Kind: "server", Hosts: []string{domain, "::1"}, Days: 60}))
	clientID := saved(repo.PKIIssue(ctx, PKIRequest{Name: tag + "-client", CommonName: "gateway agent", Kind: "client", Days: 15}))
	if _, err = repo.PKIIssue(ctx, PKIRequest{Name: "intermediate", CommonName: "Forbidden", Kind: "ca", CAID: rootID, Days: 1}); err == nil {
		t.Fatal("issued intermediate")
	}
	root := material(rootID, "trust")
	if len(root.Key) > 0 {
		t.Fatal("CA key sent to node")
	}
	for _, kind := range []string{"ca", "server", "client"} {
		_, err = repo.PKIMaterial(ctx, 1, rootID, kind)
		reject(err)
	}
	_, err = repo.PKIMaterial(ctx, 1, clientID, "server")
	reject(err)
	reject(repo.RetryCertificate(ctx, serverID))
	pub, err := repo.PKIPublic(ctx, rootID)
	check(err)
	if !bytes.Equal(pub, root.Chain) || bytes.Contains(pub, []byte("PRIVATE KEY")) {
		t.Fatal("bad CA export")
	}
	if _, err = repo.ClaimOrder(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("ACME picked up local certificate", err)
	}
	testPKITLS(t, material(serverID, "server"), material(clientID, "client"), pub, domain, 1, 1)
	rootDetail := detail(rootID)
	if len(rootDetail.Children) != 2 || rootDetail.Problem != "" || !rootDetail.Chain[0].SelfSigned {
		t.Fatal("missing CA child links", rootDetail)
	}
	if d := detail(serverID); d.Chain[0].Until.After(rootDetail.Chain[0].Until) {
		t.Fatal("outlived the issuer")
	}
	wildcard := saved(repo.PKIIssue(ctx, PKIRequest{Name: tag + "-wild", CommonName: "wild", Kind: "server", Hosts: []string{"*.example.test"}, Days: 15}))
	_, err = repo.PKIMaterial(ctx, 1, wildcard, "server")
	reject(err)
	check(repo.SetCertificateNodes(ctx, wildcard, []int64{1}))
	material(wildcard, "server")
	check(repo.SetCertificateNodes(ctx, wildcard, nil))
	_, err = repo.PKIMaterial(ctx, 1, wildcard, "server")
	reject(err)

	parent := testPKI(t, "Existing root", "ca", nil)
	intermediate := testPKI(t, "Existing issuer", "ca", &parent)
	wrong := testPKI(t, "Existing issuer", "ca", &parent)
	leaf := testPKI(t, domain, "server", &intermediate)
	expired := testPKI(t, domain, "expired", &intermediate)
	_, err = repo.PKIImport(ctx, PKIRequest{Name: tag + "-wrong-key", Kind: "ca", Chain: intermediate.pem(), Key: wrong.keyPEM})
	reject(err)
	_, err = repo.PKIImport(ctx, PKIRequest{Name: tag + "-expired", Kind: "server", Chain: expired.pem(), Key: expired.keyPEM})
	reject(err)
	_, err = repo.PKIImport(ctx, PKIRequest{Name: tag + "-trust-key", Kind: "trust", Chain: parent.pem(), Key: parent.keyPEM})
	reject(err)
	imported := saved(repo.PKIImport(ctx, PKIRequest{Name: tag + "-import", Kind: "server", Chain: leaf.pem(), Key: leaf.keyPEM}))
	publicID := saved(repo.PKIImport(ctx, PKIRequest{Name: tag + "-view", Kind: "server", Chain: leaf.pem()}))
	publicClient := testPKI(t, "view", "client", &parent)
	viewID := saved(repo.PKIImport(ctx, PKIRequest{Name: tag + "-view-client", Kind: "client", Chain: publicClient.pem()}))
	for id, purpose := range map[int64]string{publicID: "server", viewID: "client"} {
		if d := detail(id); d.Kind != purpose || d.Provided != 1 {
			t.Fatal("cannot inspect public-only identity")
		}
		_, err = repo.PKIMaterial(ctx, 1, id, purpose)
		reject(err)
	}
	if d := detail(imported); len(d.Chain) != 1 || d.Problem == "" {
		t.Fatal("missing parent not shown")
	}
	saved(repo.PKIImport(ctx, PKIRequest{Name: tag + "-same-name", Kind: "ca", Chain: wrong.pem()}))
	if d := detail(imported); len(d.Chain) != 1 || !strings.Contains(d.Problem, "同名") {
		t.Fatal("linked wrong issuer")
	}
	reject(repo.PKIAppend(ctx, imported, wrong.pem()))
	interID := saved(repo.PKIImport(ctx, PKIRequest{Name: tag + "-issuer", Kind: "ca", Chain: intermediate.pem(), Key: intermediate.keyPEM}))
	if d := detail(imported); len(d.Chain) != 2 || d.Provided != 1 || d.Problem == "" {
		t.Fatal("partial chain missing")
	}
	check(repo.PKIAppend(ctx, interID, parent.pem()))
	if d := detail(imported); len(d.Chain) != 3 || d.Problem != "" || len(d.Chain[1].Links) != 1 || d.Chain[1].Links[0].ID != interID {
		t.Fatal("chain not completed", d)
	}
	check(repo.PKISetDefault(ctx, interID))
	importedClient := saved(repo.PKIIssue(ctx, PKIRequest{Name: tag + "-signed", CommonName: "test client", Kind: "client", Days: 12}))
	trustID := saved(repo.PKIImport(ctx, PKIRequest{Name: tag + "-anchor", Kind: "trust", Chain: parent.pem()}))
	checkTrust := material(trustID, "trust")
	if len(checkTrust.Key) > 0 || !bytes.Equal(checkTrust.Chain, parent.pem()) {
		t.Fatal("trust not isolated")
	}
	testPKITLS(t, material(imported, "server"), material(importedClient, "client"), checkTrust.Chain, domain, 2, 2)
	testSelf := testPKI(t, domain, "server", nil)
	selfID := saved(repo.PKIImport(ctx, PKIRequest{Name: tag + "-self", Kind: "trust", Chain: testSelf.pem()}))
	if d := detail(selfID); !d.Chain[0].SelfSigned || d.Problem != "" || len(d.Chain) != 1 {
		t.Fatal("wrong self-signed chain")
	}
	if _, err := repo.PKIMaterial(ctx, 1, selfID, "client"); err == nil {
		t.Fatal("trusted server used as identity")
	}
	fullID := saved(repo.PKIImport(ctx, PKIRequest{Name: tag + "-full", Kind: "server", Chain: append(append(leaf.pem(), intermediate.pem()...), parent.pem()...), Key: leaf.keyPEM}))
	if d := detail(fullID); len(d.Chain) != 3 || d.Provided != 3 {
		t.Fatal("lost supplied chain")
	}
	var encrypted []byte
	check(db.QueryRowContext(ctx, "SELECT key_cipher FROM certificates WHERE id=$1", interID).Scan(&encrypted))
	items, err := repo.PKIList(ctx)
	check(err)
	defaults := 0
	for _, item := range items {
		if item.Default {
			defaults++
			if item.ID != interID {
				t.Fatal("wrong default CA")
			}
		}
	}
	if defaults != 1 {
		t.Fatal("missing default CA")
	}
	raw, err := json.Marshal([]any{items, detail(interID), detail(importedClient)})
	check(err)
	if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(encrypted, []byte("PRIVATE KEY")) || bytes.Contains(raw, intermediate.keyPEM) {
		t.Fatal("key exposed")
	}
	servers, err := repo.Certificates(ctx)
	check(err)
	for _, cert := range servers {
		if cert.ID == publicID && !cert.PublicOnly {
			t.Fatal("public only certificate exposed as bindable")
		}
		if cert.Kind != "fixed" && cert.Kind != "wildcard" {
			t.Fatal("non-server listed for site binding")
		}
	}
	_, err = db.ExecContext(ctx, "INSERT INTO gateway_l4_certificates(node_id,cert_id,purpose) VALUES (1,$1,'trust')", trustID)
	check(err)
	defer db.ExecContext(ctx, "DELETE FROM gateway_l4_certificates WHERE cert_id=$1", trustID)
	reject(repo.DeleteCertificate(ctx, trustID))
	if d := detail(trustID); len(d.References) != 1 || d.References[0].Purpose != "trust" {
		t.Fatal("missing explicit trust reference")
	}
	s := Store{DB: db, Certificates: repo}
	site := Site{Name: tag, PublicURL: "https://" + domain, UpstreamURL: "http://localhost", Policy: "public", Enabled: true, NodeIDs: []int64{1}}
	check(site.Normalize("control.test"))
	site, err = s.SaveSite(ctx, site)
	check(err)
	defer s.DeleteSite(ctx, site.ID)
	if err = repo.BindSite(ctx, SiteHTTPS{SiteID: site.ID, CertificateID: clientID}); err == nil {
		t.Fatal("client used as website identity")
	}
	reject(repo.BindSite(ctx, SiteHTTPS{SiteID: site.ID, CertificateID: publicID}))
	check(repo.BindSite(ctx, SiteHTTPS{SiteID: site.ID, CertificateID: imported}))
	defer repo.BindSite(ctx, SiteHTTPS{SiteID: site.ID})
	web, err := repo.NodeCertificates(ctx, 1)
	check(err)
	if len(web) != 1 || !bytes.Equal(web[0].Chain, material(imported, "server").Chain) {
		t.Fatal("website did not receive the completed identity")
	}
}
