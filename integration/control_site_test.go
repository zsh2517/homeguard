package integration

import (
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
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"homelab-gateway/internal/nodelink"
	"homelab-gateway/internal/store"
)

// Complete a fixture order offline, before the controller's ACME worker starts.
// Exercise real certificate delivery and hostname verification on the SELF node.
func controlSiteCertificate(t *testing.T, repo *store.CertificateStore, hosts ...string) (int64, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: hosts, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("could not trust fixture certificate")
	}
	id, err := repo.CreateCertificate(t.Context(), store.Certificate{Name: hosts[0], Kind: "fixed", Method: "dns-01", Domains: hosts}, nil)
	if err != nil {
		t.Fatal(err)
	}
	order, err := repo.ClaimOrder(t.Context())
	if err != nil || order.ID != id {
		t.Fatalf("expected the isolated test order, got #%d: %v", order.ID, err)
	}
	if err = repo.CompleteOrder(t.Context(), order, cert, private, leaf.NotAfter); err != nil {
		t.Fatal(err)
	}
	return id, roots
}

// Dial loopback with the public authority so both TLS SNI and HTTP/2 :authority
// match the controller, without registering a DNS entry or installing a CA.
func checkControlNodeStream(t *testing.T, db *sql.DB, origin *url.URL, roots *x509.CertPool) {
	t.Helper()
	s := &store.Store{DB: db}
	node, token, err := s.CreateNode(t.Context(), origin.Hostname())
	if err != nil {
		t.Fatal(err)
	}
	defer s.DeleteNode(t.Context(), node.ID)
	conn, err := grpc.NewClient("passthrough:///127.0.0.1:"+origin.Port(),
		grpc.WithNoProxy(), grpc.WithAuthority(origin.Host),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token, "homeguard-tls", "true")
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, nodelink.ServicePrefix+"Connect")
	if err != nil {
		t.Fatal(err)
	}
	var update wrapperspb.BytesValue
	if err = stream.RecvMsg(&update); err != nil {
		t.Fatal(err)
	}
	var frame struct {
		Sequence uint64
		State    *struct{ Routes, Certificates []json.RawMessage }
	}
	if json.Unmarshal(update.Value, &frame) != nil || frame.Sequence != 1 || frame.State == nil || len(frame.State.Routes) != 0 || len(frame.State.Certificates) != 0 {
		t.Fatal("unexpected configuration or SELF credentials delivered to a remote node")
	}
	if err = stream.SendMsg(wrapperspb.UInt64(frame.Sequence)); err != nil {
		t.Fatal(err)
	}
}

func TestControlSite(t *testing.T) {
	exe := os.Getenv("GATEWAY_TEST_BINARY")
	if exe == "" || os.Getenv("GATEWAY_TEST_SINGLE_ADMIN") != "1" {
		t.Skip("requires an isolated migrated database with a test certificate key")
	}
	db, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := []byte("0123456789abcdef0123456789abcdef")
	repo, err := store.NewCertificateStore(t.Context(), db, key, true)
	if err != nil {
		t.Fatal(err)
	}
	host := "control-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ".test"
	alias := "alias." + host
	certID, roots := controlSiteCertificate(t, repo, host, alias)
	defer func() {
		if err := repo.DeleteCertificate(t.Context(), certID); err != nil {
			t.Error(err)
		}
	}()

	directPort, plainPort, tlsPort := availablePort(t), availablePort(t), availablePort(t)
	for plainPort == directPort {
		plainPort = availablePort(t)
	}
	for tlsPort == directPort || tlsPort == plainPort {
		tlsPort = availablePort(t)
	}
	direct := fmt.Sprintf("http://127.0.0.1:%d", directPort)
	plain := fmt.Sprintf("http://%s:%d", host, plainPort)
	origin := fmt.Sprintf("https://%s:%d", host, tlsPort)
	alt := fmt.Sprintf("https://%s:%d", alias, tlsPort)
	admin := browser(t)
	start := func(setting, controlURL string, httpPort int) func() {
		t.Helper()
		config := fmt.Sprintf(`[control]
listen="127.0.0.1:%d"
public_url=%q
self_token="control-site-fixture"
acme_staging=true
certificate_aes_key=%q
%s
[gateway]
listen="127.0.0.1:%d"
https_listen="127.0.0.1:%d"
control_url=%q
control_token="control-site-fixture"
`, directPort, origin, base64.StdEncoding.EncodeToString(key), setting, httpPort, tlsPort, controlURL)
		stop := runNodeTestProcess(t, exe, config, false)
		if httpPort != directPort {
			waitNodeStatus(t, admin, direct+"/healthz", 200)
		}
		waitNodeStatus(t, admin, fmt.Sprintf("http://unassigned.test:%d/", httpPort), 404)
		return stop
	}
	stop := start("", direct, plainPort)
	password := os.Getenv("GATEWAY_TEST_ADMIN_PASSWORD")
	request(t, admin, "POST", direct+"/api/login", map[string]string{"username": "admin", "password": password}, 200)
	var sites []store.Site
	if err := json.Unmarshal(request(t, admin, "GET", direct+"/api/sites", nil, 200).body, &sites); err != nil || len(sites) == 0 || !sites[0].IsControl {
		t.Fatalf("control site not pinned: %v", err)
	}
	site := sites[0]
	if site.Enabled || site.Policy != "public" || site.UserAuth || site.PasswordAuth || len(site.NodeIDs) != 1 || site.NodeIDs[0] != store.SelfNodeID {
		t.Fatal("unexpected initial control site state")
	}
	defer func() {
		if err := repo.BindSite(t.Context(), store.SiteHTTPS{SiteID: site.ID}); err != nil {
			t.Error(err)
		}
		if _, err := (&store.Store{DB: db}).SaveControlSite(t.Context(), site); err != nil {
			t.Error(err)
		}
	}()
	path := fmt.Sprintf("/sites/%d", site.ID)
	list := string(request(t, admin, "GET", direct+"/sites", nil, 200).body)
	if regexp.MustCompile(`/sites/[0-9]+/edit`).FindString(list) != path+"/edit" || strings.Contains(list, path+"/copy") || strings.Contains(list, path+"/delete") {
		t.Fatal("control site must be first and cannot be copied or deleted")
	}
	editor := request(t, admin, "GET", direct+path+"/edit", nil, 200)
	for _, field := range []string{"policy", "user_auth", "password_auth", "node_ids", "upstream_url", "site_group_id", "enabled"} {
		if strings.Contains(string(editor.body), `name="`+field+`"`) {
			t.Fatalf("unexpected control site field %s", field)
		}
		request(t, admin, "POST", direct+path, url.Values{"csrf_token": {formValue(t, editor, "csrf_token")}, "public_url": {origin}, field: {"1"}}, 400)
	}
	request(t, admin, "GET", direct+path+"/copy", nil, 404)
	request(t, admin, "DELETE", direct+"/api"+path, nil, 404)
	ordinary := map[string]any{"name": "ordinary", "public_url": "https://ordinary.test", "upstream_url": "http://localhost", "policy": "authenticated"}
	request(t, admin, "PUT", direct+"/api"+path, ordinary, 404)
	ordinary["public_url"] = origin
	request(t, admin, "POST", direct+"/api/sites", ordinary, 400)
	submitForm(t, admin, editor, direct+path, url.Values{"public_url": {origin}, "aliases": {alt}, "request_log_mode": {"detailed"}})
	request(t, admin, "GET", plain+"/login", nil, 404)
	stop()

	// The public URL cannot resolve or complete TLS yet. SELF must bootstrap locally.
	stop = start("access_in_gateway=true", origin, plainPort)
	request(t, admin, "GET", direct+"/api/me", nil, 200)
	visitor := browser(t)
	tr := visitor.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{RootCAs: roots}
	tr.ForceAttemptHTTP2 = true
	request(t, visitor, "GET", plain+"/api/me", nil, 401)
	httpsPage := request(t, admin, "GET", direct+path+"/https", nil, 200)
	submitForm(t, admin, httpsPage, direct+path+"/https", url.Values{"certificate_id": {strconv.FormatInt(certID, 10)}, "force_https": {"on"}})
	waitNodeStatus(t, visitor, origin+"/healthz", 200)
	redirect := request(t, visitor, "GET", plain+"/login?view=full", nil, 200)
	if redirect.url.String() != origin+"/login?view=full" {
		t.Fatalf("wrong control redirect: %s", redirect.url)
	}
	submitForm(t, visitor, redirect, origin+"/login", url.Values{"username": {"admin"}, "password": {password}})
	request(t, visitor, "GET", origin+"/api/me?probe="+host, nil, 200)
	request(t, visitor, "GET", alt+"/api/me", nil, 401)
	request(t, visitor, "GET", alt+"/login", nil, 200)
	request(t, visitor, "GET", origin+"/sites", nil, 200)
	checkControlNodeStream(t, db, redirect.url, roots)

	deadline := time.Now().Add(5 * time.Second)
	for {
		var ok bool
		err := db.QueryRow(`SELECT EXISTS (SELECT FROM access_logs WHERE site_id=$1 AND host=$2
			AND node_id=1 AND request_path='/api/me' AND status_code=200 AND auth_method='public'
			AND username='admin' AND details IS NOT NULL AND request_query='' AND referer='')`, site.ID, redirect.url.Host).Scan(&ok)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("missing sanitized HTTPS control request in SELF access logs")
		}
		time.Sleep(25 * time.Millisecond)
	}
	stop()
	// Sharing the HTTP listener must not bypass the active redirect policy.
	shared := fmt.Sprintf("http://%s:%d", host, directPort)
	stop = start("access_in_gateway=true", origin, directPort)
	if got := request(t, visitor, "GET", shared+"/healthz", nil, 200); got.url.String() != origin+"/healthz" {
		t.Fatalf("shared port bypassed HTTPS policy: %v", got.url)
	}
	stop()
	// Existing shared-port deployments retain direct issuer routing when
	// the built-in route is inactive, even with a saved HTTPS binding.
	stop = start("", direct, directPort)
	if got := request(t, admin, "GET", shared+"/healthz", nil, 200); got.url.String() != shared+"/healthz" {
		t.Fatalf("lost legacy shared control route: %v", got.url)
	}
	stop()
	stop = start("access_in_gateway=false", direct, plainPort)
	defer stop()
	request(t, admin, "GET", direct+"/api/me", nil, 200)
	request(t, admin, "GET", plain+"/login", nil, 404)
	restored := request(t, admin, "GET", direct+path+"/edit", nil, 200)
	if !strings.Contains(string(restored.body), alt) {
		t.Fatal("disabling gateway access lost configured aliases")
	}
}
