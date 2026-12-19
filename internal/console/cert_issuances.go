package console

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"homelab-gateway/internal/store"
)

type issuanceReader interface {
	CertificateIssuances(context.Context, int64, int, int) ([]store.CertificateIssuance, int64, error)
}

type issuanceEntry struct {
	store.CertificateIssuance
	Started, Finished, Expiry string
	Trigger, Result, Badge    string
}

type issuanceHistory struct {
	Inline            bool
	CertificateID     int64
	Page              int
	Total, Pages      int64
	Rows              []issuanceEntry
	First, Prev, Next string
}

func describeIssuance(row store.CertificateIssuance) issuanceEntry {
	format := func(t *time.Time) string {
		if t == nil {
			return "—"
		}
		return t.In(auditZone).Format("2006-01-02 15:04:05")
	}
	entry := issuanceEntry{
		CertificateIssuance: row,
		Started:             format(&row.StartedAt), Finished: format(row.FinishedAt), Expiry: format(row.NotAfter),
	}
	switch row.Reason {
	case "initial":
		entry.Trigger = "首次申请"
	case "manual":
		entry.Trigger = "手动申请"
	case "renewal":
		entry.Trigger = "自动续期"
	case "retry":
		entry.Trigger = "自动重试"
	case "recovered":
		entry.Trigger = "中断后重试"
	default:
		entry.Trigger = row.Reason
	}
	switch row.Status {
	case "issuing":
		entry.Result, entry.Badge = "签发中", "badge-warn"
	case "success":
		entry.Result, entry.Badge = "签发成功", "badge-ok"
	case "failed":
		entry.Result, entry.Badge = "签发失败", "badge-danger"
	case "interrupted":
		entry.Result, entry.Badge = "已中断", "badge-danger"
	default:
		entry.Result = row.Status
	}
	return entry
}

// The detail page is always scoped to its own certificate. The global history
// also accepts IDs of deleted certificates, whose snapshots remain readable.
func loadIssuances(ctx context.Context, repo issuanceReader, q url.Values, detailID int64) (issuanceHistory, error) {
	h := issuanceHistory{Inline: detailID != 0, CertificateID: detailID, Page: 1}
	if raw := q.Get("certificate_id"); !h.Inline && raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 1 {
			return h, fmt.Errorf("%w：证书编号无效。", store.ErrBadInput)
		}
		h.CertificateID = id
	}
	if raw := q.Get("page"); raw != "" {
		page, err := strconv.Atoi(raw)
		if err != nil || page < 1 || page > 1000000 {
			return h, fmt.Errorf("%w：页码无效。", store.ErrBadInput)
		}
		h.Page = page
	}
	const pageSize = 20
	rows, total, err := repo.CertificateIssuances(ctx, h.CertificateID, h.Page, pageSize)
	if err != nil {
		return h, err
	}
	for _, row := range rows {
		h.Rows = append(h.Rows, describeIssuance(row))
	}
	h.Total = total
	h.Pages = (total + pageSize - 1) / pageSize
	link := func(page int) string {
		if h.Inline {
			return fmt.Sprintf("/certificates/%d?page=%d#issuances", h.CertificateID, page)
		}
		query := url.Values{"page": {strconv.Itoa(page)}}
		if h.CertificateID > 0 {
			query.Set("certificate_id", strconv.FormatInt(h.CertificateID, 10))
		}
		return "/certificates/issuances?" + query.Encode()
	}
	if h.Page > 1 {
		h.First = link(1)
		h.Prev = link(h.Page - 1)
	}
	if int64(h.Page) < h.Pages {
		h.Next = link(h.Page + 1)
	}
	return h, nil
}

func (c console) certificateIssuances(w http.ResponseWriter, r *http.Request, u store.User) {
	history, err := loadIssuances(r.Context(), c.store.Certificates, r.URL.Query(), 0)
	if err != nil {
		status, msg := certFormResult(err)
		http.Error(w, msg, status)
		return
	}
	c.render(w, r, 200, "cert-issuances.html", map[string]any{
		"user": u, "title": "证书签发记录", "section": "certificates", "history": history,
	})
}
