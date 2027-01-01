package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"homelab-gateway/internal/audit"
)

// Site origins are shared by staging and production. Both save paths lock
// the site row first so an origin edit cannot race with enabling redirects.
func validateSiteHTTPSChanges(ctx context.Context, tx *sql.Tx, site Site) error {
	rows, err := tx.QueryContext(ctx, `SELECT h.force_https OR h.pending_force_https, to_json(c.domains), to_json(bound.domains)
        FROM site_https h LEFT JOIN certificates c ON c.id=h.pending_certificate_id
        LEFT JOIN certificates bound ON $2 AND bound.id=h.certificate_id WHERE h.site_id=$1`, site.ID, site.IsControl)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var forced bool
		var pending, active []byte
		if err = rows.Scan(&forced, &pending, &active); err != nil {
			return err
		}
		if forced {
			for _, origin := range append([]string{site.PublicURL}, site.Aliases...) {
				if !strings.HasPrefix(origin, "https://") {
					return certInput("站点已开启或待开启强制 HTTPS，请先在 HTTPS 设置中关闭强制跳转，再修改 HTTP 入口")
				}
			}
		}
		if len(pending) > 0 {
			var domains []string
			if err = json.Unmarshal(pending, &domains); err != nil {
				return err
			}
			if !CertificateCovers(domains, site.Domain) {
				return certInput("待切换的证书不覆盖新主域名，请先在 HTTPS 设置中取消待切换")
			}
		}
		// A domain edit must not silently detach the controller's live TLS key.
		if len(active) > 0 {
			var domains []string
			if err = json.Unmarshal(active, &domains); err != nil {
				return err
			}
			if !CertificateCovers(domains, site.Domain) {
				return certInput("已绑定的证书不覆盖控制面新主域名，请先在 HTTPS 设置中更换或解绑证书")
			}
		}
	}
	return rows.Err()
}

func (c *CertificateStore) BindSite(ctx context.Context, settings SiteHTTPS) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = c.bindSite(ctx, tx, settings, false); err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("certificate_id=%d force_https=%t", settings.CertificateID, settings.ForceHTTPS))
	return audit.CommitManagement(ctx, tx, settings.SiteID, settings.SiteID, "")
}

func (c *CertificateStore) bindSite(ctx context.Context, tx *sql.Tx, b SiteHTTPS, creating bool) error {
	var domain string
	err := tx.QueryRowContext(ctx, "SELECT domain FROM sites WHERE id=$1 AND deleted_at IS NULL FOR UPDATE", b.SiteID).Scan(&domain)
	if err != nil {
		return err
	}
	if domain == "" {
		return certInput("请先为控制面配置主入口地址")
	}
	if b.ForceHTTPS {
		var insecure bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM site_origins
            WHERE site_id=$1 AND deleted_at IS NULL AND origin NOT LIKE 'https://%')`, b.SiteID).Scan(&insecure)
		if err != nil {
			return err
		}
		if insecure {
			return certInput("开启强制 HTTPS 前，请先将站点主入口和所有附加入口改为 https://")
		}
	}
	if b.CertificateID != 0 {
		var names []byte
		var usable bool
		err = tx.QueryRowContext(ctx, `SELECT to_json(domains),
            key_cipher IS NOT NULL AND (COALESCE(not_after>now(),false) OR EXISTS (SELECT FROM site_https WHERE site_id=$3 AND certificate_id=$1))
            FROM certificates WHERE id=$1 AND staging=$2 AND kind IN ('fixed','wildcard') FOR SHARE`, b.CertificateID, c.staging, b.SiteID).Scan(&names, &usable)
		if err != nil {
			return err
		}
		if !creating && !usable {
			return certInput("证书缺少私钥、尚未签发或已过期")
		}
		var domains []string
		if err = json.Unmarshal(names, &domains); err != nil {
			return err
		}
		if !CertificateCovers(domains, domain) {
			return certInput("证书必须覆盖站点主域名")
		}
	}
	// A user cancelling or replacing a pending switch may have submitted
	// just as the worker completed it. Never roll back that new activation.
	if b.PendingCertificateID != 0 {
		var current bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM site_https
            WHERE site_id=$1 AND staging=$2 AND pending_certificate_id=$3 FOR UPDATE)`,
			b.SiteID, c.staging, b.PendingCertificateID).Scan(&current)
		if err != nil {
			return err
		}
		if !current {
			return certInput("站点的待切换证书已变化，请刷新页面后重新提交")
		}
	}
	if b.CertificateID == 0 && !b.ForceHTTPS {
		_, err = tx.ExecContext(ctx, "DELETE FROM site_https WHERE site_id=$1 AND staging=$2", b.SiteID, c.staging)
		return err
	}
	if creating {
		_, err = tx.ExecContext(ctx, `INSERT INTO site_https(site_id,staging,force_https,pending_certificate_id,pending_force_https)
            VALUES ($1,$2,false,$3,$4) ON CONFLICT (site_id,staging) DO UPDATE
            SET pending_certificate_id=EXCLUDED.pending_certificate_id,pending_force_https=EXCLUDED.pending_force_https`,
			b.SiteID, c.staging, b.CertificateID, b.ForceHTTPS)
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO site_https(site_id,staging,certificate_id,force_https)
        VALUES ($1,$2,NULLIF($3::bigint,0),$4)
        ON CONFLICT (site_id,staging) DO UPDATE SET certificate_id=EXCLUDED.certificate_id,force_https=EXCLUDED.force_https,
        pending_certificate_id=NULL,pending_force_https=false`, b.SiteID, c.staging, b.CertificateID, b.ForceHTTPS)
	return err
}

func (c *CertificateStore) SiteBindings(ctx context.Context) ([]SiteHTTPS, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT h.site_id,COALESCE(h.certificate_id,0),h.force_https,
        COALESCE(h.pending_certificate_id,0),h.pending_force_https
        FROM site_https h JOIN sites s ON s.id=h.site_id WHERE s.deleted_at IS NULL AND h.staging=$1 ORDER BY h.site_id`, c.staging)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteHTTPS
	for rows.Next() {
		var b SiteHTTPS
		if err = rows.Scan(&b.SiteID, &b.CertificateID, &b.ForceHTTPS, &b.PendingCertificateID, &b.PendingForceHTTPS); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (c *CertificateStore) ForcedSites(ctx context.Context, nodeID int64) ([]int64, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT s.id FROM sites s JOIN site_https h ON h.site_id=s.id
        WHERE s.deleted_at IS NULL AND s.enabled AND h.force_https AND h.staging=$2 AND `+nodeAssignment+" ORDER BY s.id", nodeID, c.staging)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// A single snapshot checks assignment, wildcard grants, expiry, current site
// origins and the encrypted material. A failed renewal may still have a valid
// previous certificate. Never decrypt a key for an alias-only match.
func (c *CertificateStore) NodeCertificates(ctx context.Context, nodeID int64) ([]NodeCertificate, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT c.id,c.kind,to_json(c.domains),c.chain_cipher,c.key_cipher,c.method,
        json_agg(json_build_object('main',s.domain,'host',o.domain) ORDER BY o.domain)
        FROM certificates c JOIN site_https h ON h.certificate_id=c.id AND h.staging=c.staging
        JOIN sites s ON s.id=h.site_id AND s.enabled AND s.deleted_at IS NULL
        JOIN site_origins o ON o.site_id=s.id AND o.deleted_at IS NULL
        WHERE c.staging=$2 AND c.kind IN ('fixed','wildcard') AND c.key_cipher IS NOT NULL AND c.not_after>now() AND
          (c.kind='fixed' OR EXISTS(SELECT FROM certificate_nodes a WHERE a.certificate_id=c.id AND a.node_id=$1))
          AND `+nodeAssignment+" GROUP BY c.id ORDER BY c.id", nodeID, c.staging)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeCertificate
	var managed []bool
	for rows.Next() {
		var n NodeCertificate
		var names, hosts, chain, key []byte
		var meta Certificate
		if err = rows.Scan(&n.ID, &meta.Kind, &names, &chain, &key, &meta.Method, &hosts); err != nil {
			return nil, err
		}
		meta.Staging = c.staging
		if err = json.Unmarshal(names, &meta.Domains); err != nil {
			return nil, err
		}
		var origins []struct{ Main, Host string }
		if err = json.Unmarshal(hosts, &origins); err != nil {
			return nil, err
		}
		for _, o := range origins {
			if CertificateCovers(meta.Domains, o.Main) && CertificateCovers(meta.Domains, o.Host) {
				n.Hosts = append(n.Hosts, o.Host)
			}
		}
		if len(n.Hosts) == 0 {
			continue
		}
		n.Chain, err = c.open(materialPurpose(meta, "chain"), n.ID, chain)
		if err != nil {
			return nil, err
		}
		n.Key, err = c.open(materialPurpose(meta, "key"), n.ID, key)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
		managed = append(managed, meta.Method == "imported" || meta.Method == "local")
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	// Reuse one public-issuer lookup for all manually managed website chains.
	// Avoid issuing nested queries while the original rows still hold a connection.
	var pool []pkiIssuer
	ready := out[:0]
	for i, n := range out {
		if managed[i] {
			chain, err := decodePKIChain(n.Chain)
			if err != nil {
				return nil, err
			}
			if checkPKIChain(chain, "server") != nil {
				clear(n.Key)
				continue
			}
			if !pkiSelfSigned(chain[len(chain)-1]) {
				if pool == nil {
					pool, err = c.pkiPool(ctx, c.db, false)
					if err != nil {
						return nil, err
					}
				}
				chain, _ = resolvePKI(chain, pool, "server")
			}
			n.Chain = pkiHandshake(chain)
		}
		ready = append(ready, n)
	}
	return ready, nil
}
