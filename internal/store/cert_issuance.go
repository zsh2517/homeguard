package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"time"
)

// CertificateIssuance describes one claimed attempt, including the request
// as it was at claim time. Deleted reflects the current certificate list.
type CertificateIssuance struct {
	ID, CertificateID, Attempt int64
	Name, Kind, Method         string
	Staging, Deleted           bool
	Domains                    []string
	Reason                     string // initial, manual, renewal, retry, recovered
	Status                     string // issuing, success, failed, interrupted
	LastError                  string // public summary only
	StartedAt                  time.Time
	FinishedAt, NotAfter       *time.Time
}

// CertificateIssuances uses one snapshot for the count, page and deletion
// flags. ID zero selects both environments and includes deleted certificates.
func (c *CertificateStore) CertificateIssuances(ctx context.Context, certificateID int64, page, pageSize int) ([]CertificateIssuance, int64, error) {
	if certificateID < 0 || page < 1 || pageSize < 1 || pageSize > 100 || int64(page-1) > math.MaxInt64/int64(pageSize) {
		return nil, 0, certInput("无效的证书编号或分页参数")
	}
	offset := int64(page-1) * int64(pageSize)
	tx, err := c.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var total int64
	const filter = " WHERE ($1::bigint=0 OR i.certificate_id=$1)"
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM certificate_issuances i"+filter, certificateID).Scan(&total); err != nil {
		return nil, 0, err
	}
	if offset >= total {
		return nil, total, nil
	}
	order := " ORDER BY i.id DESC"
	if certificateID != 0 {
		order = " ORDER BY i.attempt DESC"
	}
	rows, err := tx.QueryContext(ctx, `SELECT i.id,i.certificate_id,i.attempt,i.name,i.kind,i.method,
        i.staging,c.id IS NULL,to_json(i.domains),i.reason,i.status,i.last_error,i.started_at,i.finished_at,i.not_after
        FROM certificate_issuances i LEFT JOIN certificates c ON c.id=i.certificate_id`+
		filter+order+" LIMIT $2 OFFSET $3", certificateID, pageSize, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var results []CertificateIssuance
	for rows.Next() {
		var item CertificateIssuance
		var domains []byte
		if err = rows.Scan(&item.ID, &item.CertificateID, &item.Attempt, &item.Name, &item.Kind, &item.Method,
			&item.Staging, &item.Deleted, &domains, &item.Reason, &item.Status, &item.LastError, &item.StartedAt, &item.FinishedAt, &item.NotAfter); err != nil {
			return nil, 0, err
		}
		if err = json.Unmarshal(domains, &item.Domains); err != nil {
			return nil, 0, err
		}
		results = append(results, item)
	}
	return results, total, rows.Err()
}
