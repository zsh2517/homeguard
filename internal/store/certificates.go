package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"homelab-gateway/internal/audit"
)

func (c *CertificateStore) IsStaging() bool { return c.staging }

// Wildcards cover exactly one DNS label. Neither the parent name nor a
// grandchild is covered. Only concrete, valid hostnames are accepted.
func CertificateCovers(domains []string, host string) bool {
	host = canonicalDNS(host)
	if !validCertDomain(host) {
		return false
	}
	_, tail, _ := strings.Cut(host, ".")
	for _, domain := range domains {
		domain = canonicalDNS(domain)
		if domain == host || domain == "*."+tail {
			return true
		}
	}
	return false
}

func normalizeCertificate(cert *Certificate) error {
	cert.Name = strings.TrimSpace(cert.Name)
	if !certNameOK(cert.Name) {
		return certInput("证书名称需为 1 至 120 个字符")
	}
	switch cert.Kind {
	case "wildcard":
		if cert.Method != "dns-01" {
			return certInput("泛解析证书仅支持 DNS-01")
		}
	case "fixed":
		if cert.Method != "dns-01" && cert.Method != "http-01" {
			return certInput("请选择 DNS-01 或 HTTP-01 验证")
		}
		if len(cert.NodeIDs) != 0 {
			return certInput("固定解析证书自动按站点分配节点")
		}
	default:
		return certInput("无效的证书类型")
	}
	if len(cert.Domains) < 1 || len(cert.Domains) > 100 {
		return certInput("每张证书需填写 1 至 100 个域名")
	}
	domains := make([]string, 0, len(cert.Domains))
	seen := make(map[string]bool)
	for _, raw := range cert.Domains {
		name := canonicalDNS(raw)
		base, wild := strings.CutPrefix(name, "*.")
		if wild && cert.Kind != "wildcard" {
			return certInput("通配符域名必须使用泛解析证书")
		}
		if len(name) > 253 || !validCertDomain(base) {
			return certInput("请填写有效域名，不含协议、端口或路径。通配符仅允许位于最左侧一级")
		}
		if seen[name] {
			return certInput("同一张证书的域名不可重复")
		}
		domains = append(domains, name)
		seen[name] = true
	}
	cert.Domains = domains
	return nil
}

const certificateColumns = `c.id,c.name,c.kind,c.method,to_json(c.domains),c.staging,c.status,c.last_error,c.not_after,c.attempt,
    (c.not_after IS NOT NULL AND c.key_cipher IS NULL),
    (SELECT COALESCE(json_agg(a.node_id ORDER BY a.node_id),'[]') FROM certificate_nodes a
     JOIN gateway_nodes n ON n.id=a.node_id AND n.deleted_at IS NULL WHERE a.certificate_id=c.id)`

func scanCertificate(row rowScanner) (Certificate, error) {
	var cert Certificate
	var domains, nodes []byte
	err := row.Scan(&cert.ID, &cert.Name, &cert.Kind, &cert.Method, &domains, &cert.Staging, &cert.Status, &cert.LastError, &cert.NotAfter, &cert.Attempt, &cert.PublicOnly, &nodes)
	if err == nil {
		err = json.Unmarshal(domains, &cert.Domains)
	}
	if err == nil {
		err = json.Unmarshal(nodes, &cert.NodeIDs)
	}
	return cert, err
}

func (c *CertificateStore) Certificates(ctx context.Context) ([]Certificate, error) {
	rows, err := c.db.QueryContext(ctx, "SELECT "+certificateColumns+" FROM certificates c WHERE c.kind IN ('fixed','wildcard') ORDER BY c.id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Certificate
	for rows.Next() {
		cert, err := scanCertificate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	return out, rows.Err()
}

func (c *CertificateStore) CreateCertificate(ctx context.Context, cert Certificate, binding *SiteHTTPS) (int64, error) {
	if err := normalizeCertificate(&cert); err != nil {
		return 0, err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if cert.Method == "http-01" {
		var count int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM site_origins o JOIN sites s ON o.site_id=s.id
            WHERE o.domain=ANY($1::text[]) AND o.deleted_at IS NULL AND s.deleted_at IS NULL AND s.enabled
            AND EXISTS(SELECT FROM site_gateway_nodes a JOIN gateway_nodes n ON a.node_id=n.id
             WHERE a.site_id=o.site_id AND a.deleted_at IS NULL AND n.deleted_at IS NULL)`, cert.Domains).Scan(&count)
		if err != nil {
			return 0, err
		}
		if count != len(cert.Domains) {
			return 0, certInput("HTTP-01 的每个域名须对应已启用且分配了节点的站点")
		}
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO certificates(name,kind,method,domains,staging)
        VALUES ($1,$2,$3,$4,$5) RETURNING id`, cert.Name, cert.Kind, cert.Method, cert.Domains, c.staging).Scan(&cert.ID)
	if err != nil {
		return 0, certDBError(err, "证书名称已存在", "")
	}
	if cert.Kind == "wildcard" {
		if err = writeCertificateNodes(ctx, tx, cert.ID, cert.NodeIDs); err != nil {
			return 0, err
		}
	}
	var siteID int64
	if binding != nil {
		settings := *binding
		siteID = settings.SiteID
		settings.CertificateID = cert.ID
		if err = c.bindSite(ctx, tx, settings, true); err != nil {
			return 0, err
		}
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("kind=%s method=%s staging=%t domains=%v node_ids=%v", cert.Kind, cert.Method, c.staging, cert.Domains, cert.NodeIDs))
	return cert.ID, audit.CommitManagement(ctx, tx, cert.ID, siteID, cert.Name)
}

func writeCertificateNodes(ctx context.Context, tx *sql.Tx, id int64, ids []int64) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM certificate_nodes WHERE certificate_id=$1", id); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO certificate_nodes(certificate_id,node_id)
        SELECT $1,id FROM gateway_nodes WHERE id=ANY($2::bigint[]) AND deleted_at IS NULL ORDER BY id FOR SHARE`, id, ids)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != int64(len(ids)) {
		return certInput("所选节点不存在或重复")
	}
	return nil
}

func (c *CertificateStore) SetCertificateNodes(ctx context.Context, id int64, ids []int64) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name, kind string
	if err = tx.QueryRowContext(ctx, "SELECT name,kind FROM certificates WHERE id=$1 AND staging=$2 AND (not_after IS NULL OR key_cipher IS NOT NULL) FOR UPDATE", id, c.staging).Scan(&name, &kind); err != nil {
		return err
	}
	if kind != "wildcard" {
		return certInput("固定解析证书自动按站点分配节点")
	}
	if err = writeCertificateNodes(ctx, tx, id, ids); err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("node_ids=%v", ids))
	return audit.CommitManagement(ctx, tx, id, 0, name)
}

func (c *CertificateStore) DeleteCertificate(ctx context.Context, id int64) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	err = tx.QueryRowContext(ctx, `DELETE FROM certificates WHERE id=$1 AND staging=$2
        AND (status<>'issuing' OR next_attempt<=now()) RETURNING name`, id, c.staging).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return certInput("证书不存在、环境不一致或正在签发中")
	}
	if err != nil {
		return certDBError(err, "", "站点或四层规则仍在引用此证书，请先解除绑定或取消待切换")
	}
	return audit.CommitManagement(ctx, tx, id, 0, name)
}
