package console

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"homelab-gateway/internal/store"
)

func TestCertificateSiteMenu(t *testing.T) {
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	certs := []store.Certificate{
		{ID: 1, Name: "主域", Kind: "fixed", Domains: []string{"blog.example.com"}, Status: "ready", NotAfter: &future},
		{ID: 2, Name: "全匹配", Kind: "fixed", Domains: []string{"blog.example.com", "shop.example.com"}, Status: "ready", NotAfter: &future},
		{ID: 3, Name: "别名", Kind: "fixed", Domains: []string{"shop.example.com"}, Status: "ready", NotAfter: &future},
		{ID: 4, Name: "授权不足", Kind: "wildcard", Domains: []string{"*.example.com"}, Status: "ready", NotAfter: &future, NodeIDs: []int64{11}},
		{ID: 5, Name: "多个精确", Kind: "wildcard", Domains: []string{"blog.example.com"}, Status: "ready", NotAfter: &future, NodeIDs: []int64{11, 12}},
		{ID: 6, Name: "已过期", Kind: "fixed", Domains: []string{"blog.example.com"}, Status: "ready", NotAfter: &past},
		{ID: 7, Name: "测试", Kind: "fixed", Domains: []string{"blog.example.com"}, Staging: true, Status: "ready", NotAfter: &future},
		{ID: 8, Name: "续期可用", Kind: "fixed", Domains: []string{"blog.example.com", "shop.example.com"}, Status: "failed", NotAfter: &future},
		{ID: 9, Name: "签发中", Kind: "fixed", Domains: []string{"blog.example.com", "shop.example.com"}, Status: "issuing"},
	}
	nodes := []store.GatewayNode{{ID: 11, Name: "node-A"}, {ID: 12, Name: "node-B"}}
	site := store.Site{ID: 22, Name: "Blog", Domain: "blog.example.com", PublicURL: "https://blog.example.com:9443", Aliases: []string{"https://shop.example.com"}, NodeIDs: []int64{11, 12}}
	hosts, err := exportSiteHosts(site)
	if err != nil {
		t.Fatal(err)
	}
	menu := siteCertificateMenu(certs, hosts, site, nodes, false, "4")
	if menu.Active != "wildcard" || !strings.Contains(menu.Warning, "node-B") || strings.Contains(menu.Warning, "node-A") {
		t.Fatal(menu)
	}
	for i, want := range [][]int64{{2, 8, 1}, {4, 5}, {}, {3, 6, 7, 9}} {
		group := menu.Groups[i]
		if len(group.Options) != len(want) {
			t.Fatalf("options %d: %+v", i, group)
		}
		for j, id := range want {
			if group.Options[j].ID != id {
				t.Fatalf("wrong ordering in %s: %+v", group.Key, group.Options)
			}
		}
	}
	if !strings.Contains(menu.Groups[3].Options[0].Reason, "附加") || !strings.Contains(menu.Groups[3].Options[2].Reason, "环境") {
		t.Fatal(menu)
	}
	body := renderCertificate(t, "site-https.html", map[string]any{
		"https":   store.SiteHTTPS{SiteID: site.ID, CertificateID: 4, PendingCertificateID: 9, PendingForceHTTPS: true},
		"pending": describeCertificate(certs[8], time.Now()),
		"menu":    menu, "hosts": hosts, "selected": "4", "quick": true, "site": site, "nodes": nodes, "cert": store.Certificate{Method: "dns-01", Kind: "fixed"},
	})
	for _, s := range []string{"可用的固定解析", "可用的泛解析", "新申请", "不可用证书", "未授权节点 node-B", "cert-unapproved", "未覆盖 shop.example.com", "仅匹配附加入口",
		"value=\"4\" checked", "value=\"3\" disabled", "value=\"new-single\"", "value=\"new-multi\"", "name=\"force_https\"", "/assets/certificates.js",
		"签发成功后自动切换证书", "保存设置并取消待切换", "签发成功后自动绑定并开启强制 HTTPS", "name=\"pending_id\" value=\"9\""} {
		if !strings.Contains(body, s) {
			t.Errorf("site HTTPS missing %q", s)
		}
	}
}

func TestCertificatePendingAndForce(t *testing.T) {
	site := store.Site{ID: 11, PublicURL: "https://a.example.org", Aliases: []string{"https://b.example.org"}}
	if !httpsOrigins(site) {
		t.Fatal("expected all HTTPS")
	}
	site.Aliases = append(site.Aliases, "http://c.example.org")
	if httpsOrigins(site) {
		t.Fatal("ignored HTTP alias")
	}
	cert := describeCertificate(store.Certificate{ID: 7, Kind: "fixed", Method: "http-01", Status: "pending"}, time.Now())
	body := renderCertificate(t, "certificate.html", map[string]any{
		"cert": cert, "staging": false, "pending": []store.Site{site},
	})
	if strings.Contains(body, "/certificates/7/delete") || !strings.Contains(body, "待切换") || !strings.Contains(body, "/sites/11/https") {
		t.Fatal("pending binding missing or deletable")
	}
	body = renderCertificate(t, "site-https.html", map[string]any{
		"cert": cert, "site": site, "http_origin": true, "quick": true,
		"menu": siteCertificateMenu(nil, nil, site, nil, false, "0"), "selected": "0", "https": store.SiteHTTPS{},
	})
	if !strings.Contains(body, "name=\"force_https\" disabled") || !strings.Contains(body, "所有附加入口改为 https://") {
		t.Fatal("allowed redirect from HTTP alias")
	}
}

func renderCertificate(t *testing.T, page string, data map[string]any) string {
	t.Helper()
	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	data["user"] = store.User{Role: "admin"}
	data["csrf_token"] = "proof"
	w := httptest.NewRecorder()
	if err := renderer.Render(w, 200, page, data); err != nil {
		t.Fatal(err)
	}
	body := w.Body.String()
	if strings.Contains(body, "do-not-render") || strings.Contains(body, "<inject>") {
		t.Fatal("leaked secret or markup in " + page)
	}
	if n := strings.Count(body, "method=\"post\""); n != strings.Count(body, "value=\"proof\"") {
		t.Error("missing CSRF token in " + page)
	}
	return body
}

func TestCertificateDNSCredentials(t *testing.T) {
	for _, tc := range []struct {
		id          int64
		key, secret string
		valid       bool
	}{
		{0, "", "", false},
		{0, "do-not-render-key", "", false},
		{0, "", "do-not-render-secret", false},
		{0, "do-not-render-key", "do-not-render-secret", true},
		{7, "", "", true},
		{7, "do-not-render-key", "", false},
		{7, "", "do-not-render-secret", false},
		{7, "do-not-render-key", "do-not-render-secret", true},
	} {
		k := "dynadot"
		if tc.id != 0 {
			k = "alidns" // Existing Dynadot account cannot be changed to a different kind by form tampering.
		}
		p, err := submittedProvider(store.DNSProvider{ID: tc.id, Kind: "dynadot"}, url.Values{
			"kind": {k}, "access_key": {tc.key}, "secret": {tc.secret},
		})
		if p.Kind != "dynadot" || (err == nil) != tc.valid || p.AccessKey != tc.key || p.Secret != tc.secret {
			t.Fatal("unexpected Dynadot credential validation")
		}
		if view := providerForEdit(p); view.AccessKey != "" || view.Secret != "" {
			t.Fatal("unredacted credential in form view")
		}
	}
	for _, k := range []string{"alidns", "tencentcloud", "cloudflare"} {
		p, err := submittedProvider(store.DNSProvider{}, url.Values{"kind": {k}, "access_key": {"public-id"}, "secret": {"do-not-render"}})
		view := providerForEdit(p)
		if err != nil || view.Secret != "" || (view.AccessKey == "public-id") != (k != "cloudflare") {
			t.Fatal(k)
		}
	}
}

func TestCertificatesPages(t *testing.T) {
	p := store.DNSProvider{ID: 12, Name: "<inject>", Kind: "dynadot", AccessKey: "do-not-render-key", Secret: "do-not-render"}
	providers := []store.DNSProvider{p}
	zones := []store.DNSZone{{ID: 4, Domain: "example.org", ProviderID: p.ID}}
	cert := describeCertificate(store.Certificate{ID: 7, Name: "<inject>", Kind: "wildcard", Method: "dns-01", NodeIDs: []int64{11}, Domains: []string{"*.example.org"}, Status: "failed", LastError: "<inject>"}, time.Now())
	for _, tc := range []struct {
		page          string
		edit, domains bool
		want          []string
	}{
		{"cert-dns.html", true, false, []string{"Cloudflare", "阿里云 DNS", "腾讯云 DNSPod（国内版）", "Dynadot", "API Secret", "type=\"password\" name=\"secret\"", "type=\"password\" name=\"access_key\"", "两项均留空保留原凭据"}},
		{"cert-dns.html", false, false, []string{"Dynadot", "example.org", "/certificates/providers/12/delete"}},
		{"cert-dns.html", true, true, []string{"name=\"provider_id\"", "example.org", "value=\"12\" selected"}},
		{"cert-dns.html", false, true, []string{"example.org", "/certificates/domains/4/delete"}},
		{"certificates.html", false, false, []string{"申请失败", "泛解析", "*.example.org", "/certificates/7"}},
		{"cert-new.html", false, false, []string{"name=\"accept_terms\"", "value=\"http-01\"", "value=\"dns-01\"", "name=\"node_ids\""}},
		{"certificate.html", false, false, []string{"/certificates/7/nodes", "/certificates/7/retry", "value=\"11\" checked", "&lt;inject&gt;"}},
	} {
		base := "/certificates/providers"
		if tc.domains {
			base = "/certificates/domains"
		}
		body := renderCertificate(t, tc.page, map[string]any{
			"staging": false,
			"base":    base, "edit": tc.edit, "domains": tc.domains, "provider": p, "zone": zones[0], "kinds": providerTypes,
			"providers": describeProviders(providers, zones), "zones": describeZones(zones, providers),
			"cert": cert, "certs": []certificateView{cert}, "nodes": []store.GatewayNode{{ID: 11, Name: "node-A"}},
		})
		for _, s := range tc.want {
			if !strings.Contains(body, s) {
				t.Errorf("%s edit=%t domains=%t missing %q", tc.page, tc.edit, tc.domains, s)
			}
		}
	}
}

type certificateRequestMock struct {
	store.CertificateRepository
	zones []store.DNSZone
	calls int
	site  *store.SiteHTTPS
}

func (m *certificateRequestMock) Zones(context.Context) ([]store.DNSZone, error) {
	return m.zones, nil
}

func (m *certificateRequestMock) CreateCertificate(_ context.Context, _ store.Certificate, site *store.SiteHTTPS) (int64, error) {
	m.calls++
	m.site = site
	return 12, nil
}

func TestCertificateQuickRequest(t *testing.T) {
	repo := &certificateRequestMock{zones: []store.DNSZone{{Domain: "example.org"}}}
	site := &store.SiteHTTPS{SiteID: 7, CertificateID: 4, ForceHTTPS: true}
	cert := store.Certificate{Kind: "wildcard", Method: "dns-01", Domains: []string{"a.example.org", "*.EXAMPLE.NET."}}
	ctx := context.Background()
	if _, err := requestCertificate(ctx, repo, cert, site); !errors.Is(err, store.ErrBadInput) || repo.calls != 0 {
		t.Fatalf("missing second zone did not block replacement, err=%v calls=%d", err, repo.calls)
	}
	repo.zones = append(repo.zones, store.DNSZone{Domain: "_acme-challenge.example.net"})
	if id, err := requestCertificate(ctx, repo, cert, site); err != nil || id != 12 || repo.calls != 1 || repo.site != site {
		t.Fatalf("quick request err=%v id=%d repo=%+v", err, id, repo)
	}
	repo.zones = nil
	cert = store.Certificate{Kind: "fixed", Method: "http-01", Domains: []string{"a.example.org"}}
	if _, err := requestCertificate(ctx, repo, cert, nil); err != nil || repo.calls != 2 || repo.site != nil {
		t.Fatalf("standalone HTTP-01 err=%v repo=%+v", err, repo)
	}
}

func TestCertificateRequestAndRoutes(t *testing.T) {
	data := url.Values{"name": {"TLS"}, "domains": {"  a.example.com\r\n*.example.com, b.example.org，c.example.org "}, "challenge": {"dns-01"}, "node_ids": {"2", "3"}, "accept_terms": {"1"}}
	cert, err := submittedCertificate(data, "auto")
	if err != nil || cert.Kind != "wildcard" || len(cert.Domains) != 4 || len(cert.NodeIDs) != 2 {
		t.Fatal(cert, err)
	}
	data.Set("challenge", "http-01")
	if _, err := submittedCertificate(data, "auto"); err == nil {
		t.Fatal("accepted wildcard HTTP-01")
	}
	data.Set("domains", "a.example.com b.example.org")
	if cert, err := submittedCertificate(data, "auto"); err != nil || len(cert.NodeIDs) != 0 || cert.Kind != "fixed" || cert.Method != "http-01" {
		t.Fatal(cert, err)
	}
	data.Del("accept_terms")
	if _, err := submittedCertificate(data, "fixed"); err == nil {
		t.Fatal("accepted without terms")
	}

	renderer, err := NewRenderer()
	if err != nil {
		t.Fatal(err)
	}
	c := console{store: &store.Store{}, renderer: renderer}
	mux := http.NewServeMux()
	c.registerCertificates(mux)
	for _, path := range []string{"/certificates", "/certificates/providers", "/certificates/domains/new", "/certificates/1", "/sites/42/https"} {
		if _, ok := continuation(path); !ok {
			t.Error(path)
		}
	}
	for _, path := range []string{"/certificates", "/certificates/providers", "/certificates/domains", "/certificates/1/delete", "/certificates/1/nodes", "/sites/42/https"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", path, strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		mux.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatalf("%s missing CSRF control, got %d", path, w.Code)
		}
	}
	disabled := c.withCertificates("certificates", func(http.ResponseWriter, *http.Request, store.User) { t.Fatal("should be disabled") })
	w := httptest.NewRecorder()
	disabled(w, httptest.NewRequest("GET", "/certificates", nil), store.User{Role: "admin"})
	if !strings.Contains(w.Body.String(), "certificate_aes_key") || !strings.Contains(w.Body.String(), "acme_staging") {
		t.Fatal("missing disabled instructions")
	}
}
