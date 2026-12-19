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

type mockIssuances struct {
	id         int64
	page, size int
	rows       []store.CertificateIssuance
	total      int64
}

func (m *mockIssuances) CertificateIssuances(_ context.Context, id int64, page, size int) ([]store.CertificateIssuance, int64, error) {
	m.id, m.page, m.size = id, page, size
	return m.rows, m.total, nil
}

func TestCertificateIssuancePages(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 11, 2, 20, 1, 2, 0, time.UTC)
	end := start.Add(time.Minute)
	expiry := end.Add(48 * time.Hour)
	repo := &mockIssuances{total: 43, rows: []store.CertificateIssuance{
		{ID: 81, CertificateID: 7, Name: "已移除", Kind: "wildcard", Method: "dns-01", Staging: true, Deleted: true,
			Domains: []string{"*.example.org"}, Attempt: 5, Status: "failed", Reason: "retry", LastError: "<inject>", StartedAt: start, FinishedAt: &end},
		{ID: 80, CertificateID: 5, Name: "现有", Kind: "fixed", Method: "http-01", Domains: []string{"a.example.org"},
			Attempt: 4, Status: "success", Reason: "renewal", StartedAt: start, FinishedAt: &end, NotAfter: &expiry},
	}}
	h, err := loadIssuances(ctx, repo, nil, 0)
	if err != nil || repo.id != 0 || repo.page != 1 || repo.size != 20 || h.Prev != "" || h.Pages != 3 {
		t.Fatal(h, err)
	}
	body := renderCertificate(t, "cert-issuances.html", map[string]any{"history": h})
	for _, part := range []string{"签发记录", "共 43 条", "已删除", "测试环境", "生产环境", "DNS-01", "HTTP-01",
		"自动重试", "自动续期", "签发成功", "签发失败", "&lt;inject&gt;", "第 5 次", "*.example.org",
		"2026-11-03 04:01:02", "2026-11-03 04:02:02", "2026-11-05 04:02:02",
		"href=\"/certificates/issuances?certificate_id=7\"", "href=\"/certificates/5\"", "href=\"/certificates/issuances?page=2\""} {
		if !strings.Contains(body, part) {
			t.Errorf("history missing %q", part)
		}
	}
	if strings.Contains(body, "href=\"/certificates/7\"") {
		t.Error("linked to deleted certificate")
	}
	q := url.Values{"certificate_id": {"7"}, "page": {"2"}}
	repo.rows = repo.rows[:1]
	h, err = loadIssuances(ctx, repo, q, 0)
	if err != nil || repo.id != 7 || repo.page != 2 {
		t.Fatal(h, err)
	}
	body = renderCertificate(t, "cert-issuances.html", map[string]any{"history": h})
	if !strings.Contains(body, "certificate_id=7&amp;page=3") || !strings.Contains(body, "certificate_id=7&amp;page=1") {
		t.Error("lost certificate filter on pagination")
	}

	// The detail URL always wins over any unrelated query parameter.
	h, err = loadIssuances(ctx, repo, q, 8)
	if err != nil || repo.id != 8 || repo.page != 2 {
		t.Fatal(h, err)
	}
	body = renderCertificate(t, "certificate.html", map[string]any{
		"cert": describeCertificate(store.Certificate{ID: 8, Staging: true}, start), "staging": false, "history": h,
	})
	if !strings.Contains(body, "/certificates/8?page=3#issuances") || !strings.Contains(body, "/certificates/8?page=1#issuances") || !strings.Contains(body, "自动重试") {
		t.Error("missing history or pagination in other environment")
	}
	repo.rows = nil
	q.Set("page", "4")
	h, err = loadIssuances(ctx, repo, q, 0)
	if err != nil || !strings.Contains(renderCertificate(t, "cert-issuances.html", map[string]any{"history": h}), "返回第一页") {
		t.Fatal("missing out-of-range recovery")
	}
}

func TestCertificateIssuanceValidation(t *testing.T) {
	for _, q := range []url.Values{
		{"certificate_id": {"0"}}, {"certificate_id": {"-3"}}, {"certificate_id": {"oops"}},
		{"page": {"0"}}, {"page": {"1000001"}}, {"page": {"oops"}},
	} {
		repo := &mockIssuances{}
		if _, err := loadIssuances(context.Background(), repo, q, 0); !errors.Is(err, store.ErrBadInput) || repo.size != 0 {
			t.Fatal(q, err)
		}
	}
	for _, tc := range []struct{ reason, status, trigger, result string }{
		{"manual", "issuing", "手动申请", "签发中"},
		{"initial", "interrupted", "首次申请", "已中断"},
		{"recovered", "success", "中断后重试", "签发成功"},
	} {
		entry := describeIssuance(store.CertificateIssuance{Reason: tc.reason, Status: tc.status})
		if entry.Trigger != tc.trigger || entry.Result != tc.result || entry.Finished != "—" || entry.Expiry != "—" {
			t.Fatal(entry)
		}
	}
	path := "/certificates/issuances?certificate_id=17&page=2"
	if _, ok := continuation(path); !ok {
		t.Error("history not preserved after login")
	}
	mux := http.NewServeMux()
	console{store: &store.Store{}}.registerCertificates(mux)
	if _, pattern := mux.Handler(httptest.NewRequest("GET", path, nil)); pattern != "GET /certificates/issuances" {
		t.Fatal(pattern)
	}
}
