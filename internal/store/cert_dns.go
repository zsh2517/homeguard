package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"homelab-gateway/internal/audit"
)

func certInput(message string) error { return fmt.Errorf("%w：%s", ErrBadInput, message) }

func certDBError(err error, duplicate, referenced string) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			if duplicate != "" {
				return certInput(duplicate)
			}
		case "23503", "23001":
			if referenced != "" {
				return certInput(referenced)
			}
		}
	}
	return err
}

func certNameOK(name string) bool {
	return name != "" && utf8.RuneCountInString(name) <= 120 && !strings.ContainsAny(name, "\r\n\x00")
}

func canonicalDNS(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func validCertDomain(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(l) {
			return false
		}
	}
	return true
}

// Never fall back to the parent provider on errors. A child zone may be
// delegated to a different account, and suffixes must start on label boundaries.
func MatchZone(zones []DNSZone, name string) (DNSZone, bool) {
	name = strings.TrimPrefix(canonicalDNS(name), "*.")
	best := DNSZone{}
	for _, z := range zones {
		domain := canonicalDNS(z.Domain)
		if len(domain) > len(best.Domain) && (name == domain || strings.HasSuffix(name, "."+domain)) {
			z.Domain = domain
			best = z
		}
	}
	return best, best.Domain != ""
}

func (c *CertificateStore) Providers(ctx context.Context) ([]DNSProvider, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT id,name,kind,CASE WHEN kind='dynadot' THEN '' ELSE access_key END
        FROM dns_providers ORDER BY name,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var providers []DNSProvider
	for rows.Next() {
		var p DNSProvider
		if err = rows.Scan(&p.ID, &p.Name, &p.Kind, &p.AccessKey); err != nil {
			return nil, err
		}
		providers = append(providers, p)
	}
	return providers, rows.Err()
}

func providerPurpose(p DNSProvider) string { return "dns/" + p.Kind + "/" + p.AccessKey }

func (c *CertificateStore) SaveProvider(ctx context.Context, p DNSProvider) (int64, error) {
	p.Name, p.AccessKey, p.Secret = strings.TrimSpace(p.Name), strings.TrimSpace(p.AccessKey), strings.TrimSpace(p.Secret)
	if !certNameOK(p.Name) || len(p.AccessKey) > 1024 || len(p.Secret) > 4096 || strings.ContainsAny(p.AccessKey+p.Secret, "\r\n\x00") {
		return 0, certInput("请检查提供商名称和凭据格式")
	}
	switch p.Kind {
	case "cloudflare":
		if p.AccessKey != "" {
			return 0, certInput("Cloudflare 只需在密钥栏填写 API Token")
		}
	case "dynadot":
		if p.ID == 0 && (p.AccessKey == "" || p.Secret == "") {
			return 0, certInput("请填写 Dynadot API Key 和 API Secret")
		}
		if (p.AccessKey == "") != (p.Secret == "") {
			return 0, certInput("更换 Dynadot 凭据时请同时填写 API Key 和 API Secret，两项都留空可保留原凭据")
		}
	case "alidns", "tencentcloud":
		if p.AccessKey == "" {
			return 0, certInput("请输入访问密钥 ID")
		}
	default:
		return 0, certInput("不支持的 DNS 提供商")
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var sealed []byte
	insert := p.ID == 0
	if insert {
		if p.Secret == "" {
			return 0, certInput("请填写密钥")
		}
		if err = tx.QueryRowContext(ctx, "SELECT nextval('dns_providers_id_seq')").Scan(&p.ID); err != nil {
			return 0, err
		}
	} else {
		var kind, ak string
		if err = tx.QueryRowContext(ctx, "SELECT kind,access_key,secret_cipher FROM dns_providers WHERE id=$1 FOR UPDATE", p.ID).Scan(&kind, &ak, &sealed); err != nil {
			return 0, err
		}
		if p.Kind != kind {
			return 0, certInput("请新建配置以更换 DNS 提供商类型")
		}
		if p.AccessKey != ak && p.Secret == "" {
			return 0, certInput("更改访问密钥 ID 时请同时填写新密钥")
		}
	}
	if p.Secret != "" {
		// Dynadot's API Key is a bearer credential in its own right. Seal
		// the pair together, separated by NUL (rejected in both inputs).
		plain := make([]byte, 0, len(p.AccessKey)+1+len(p.Secret))
		if p.Kind == "dynadot" {
			plain = append(plain, p.AccessKey...)
			plain = append(plain, 0)
			p.AccessKey = ""
		}
		plain = append(plain, p.Secret...)
		sealed = c.seal(providerPurpose(p), p.ID, plain)
		clear(plain)
	}
	if insert {
		_, err = tx.ExecContext(ctx, "INSERT INTO dns_providers(id,name,kind,access_key,secret_cipher) VALUES ($1,$2,$3,$4,$5)", p.ID, p.Name, p.Kind, p.AccessKey, sealed)
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE dns_providers SET name=$2,access_key=$3,secret_cipher=$4 WHERE id=$1", p.ID, p.Name, p.AccessKey, sealed)
	}
	if err != nil {
		return 0, certDBError(err, "DNS 提供商配置名称已存在", "")
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("provider=%s secret_changed=%t", p.Kind, p.Secret != ""))
	return p.ID, audit.CommitManagement(ctx, tx, p.ID, 0, p.Name)
}

func (c *CertificateStore) DeleteProvider(ctx context.Context, id int64) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	if err = tx.QueryRowContext(ctx, "DELETE FROM dns_providers WHERE id=$1 RETURNING name", id).Scan(&name); err != nil {
		return certDBError(err, "", "仍有域名绑定此提供商，请先更改域名绑定")
	}
	return audit.CommitManagement(ctx, tx, id, 0, name)
}

func (c *CertificateStore) Zones(ctx context.Context) ([]DNSZone, error) {
	rows, err := c.db.QueryContext(ctx, "SELECT id,domain,provider_id FROM dns_zones ORDER BY domain")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var zones []DNSZone
	for rows.Next() {
		var z DNSZone
		if err = rows.Scan(&z.ID, &z.Domain, &z.ProviderID); err != nil {
			return nil, err
		}
		zones = append(zones, z)
	}
	return zones, rows.Err()
}

func (c *CertificateStore) SaveZone(ctx context.Context, z DNSZone) (int64, error) {
	z.Domain = canonicalDNS(z.Domain)
	if z.ProviderID <= 0 || len(z.Domain) > 253 || !validCertDomain(strings.TrimPrefix(z.Domain, "_acme-challenge.")) {
		return 0, certInput("请选择提供商并填写有效的 DNS 区域域名，不含协议、通配符或端口")
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if z.ID == 0 {
		err = tx.QueryRowContext(ctx, "INSERT INTO dns_zones(domain,provider_id) VALUES ($1,$2) RETURNING id", z.Domain, z.ProviderID).Scan(&z.ID)
	} else {
		err = tx.QueryRowContext(ctx, "UPDATE dns_zones SET domain=$2,provider_id=$3 WHERE id=$1 RETURNING id", z.ID, z.Domain, z.ProviderID).Scan(&z.ID)
	}
	if err != nil {
		return 0, certDBError(err, "此域名已绑定 DNS 提供商", "DNS 提供商不存在")
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("provider_id=%d", z.ProviderID))
	return z.ID, audit.CommitManagement(ctx, tx, z.ID, 0, z.Domain)
}

func (c *CertificateStore) DeleteZone(ctx context.Context, id int64) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var domain string
	if err = tx.QueryRowContext(ctx, "DELETE FROM dns_zones WHERE id=$1 RETURNING domain", id).Scan(&domain); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, 0, domain)
}

// ResolveDNS fetches and decrypts exactly one selected provider, exclusively
// for the order worker. Explicit NS delegations of _acme-challenge itself
// are eligible. We do not follow CNAMEs to select another credential.
func (c *CertificateStore) ResolveDNS(ctx context.Context, name string) (DNSZone, DNSProvider, error) {
	name = strings.TrimPrefix(canonicalDNS(name), "*.")
	if name == "" || len(name) > 253 || strings.ContainsAny(name, "/:\r\n\x00 ") || strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return DNSZone{}, DNSProvider{}, certInput("无效的 DNS 记录名称")
	}
	var suffixes []string
	for name != "" {
		suffixes = append(suffixes, name)
		_, name, _ = strings.Cut(name, ".")
	}
	var z DNSZone
	var p DNSProvider
	var sealed []byte
	err := c.db.QueryRowContext(ctx, `SELECT z.id,z.domain,z.provider_id,p.name,p.kind,p.access_key,p.secret_cipher
        FROM dns_zones z JOIN dns_providers p ON p.id=z.provider_id
        WHERE z.domain=ANY($1::text[]) ORDER BY length(z.domain) DESC LIMIT 1`, suffixes).
		Scan(&z.ID, &z.Domain, &z.ProviderID, &p.Name, &p.Kind, &p.AccessKey, &sealed)
	if err != nil {
		return DNSZone{}, DNSProvider{}, err
	}
	p.ID = z.ProviderID
	plain, err := c.open(providerPurpose(p), p.ID, sealed)
	if err != nil {
		return DNSZone{}, DNSProvider{}, err
	}
	defer clear(plain)
	if p.Kind == "dynadot" {
		key, secret, ok := bytes.Cut(plain, []byte{0})
		if !ok || len(key) == 0 || len(secret) == 0 {
			return DNSZone{}, DNSProvider{}, errors.New("Dynadot 凭据无效，请重新保存 API Key 和 API Secret")
		}
		p.AccessKey, p.Secret = string(key), string(secret)
	} else {
		p.Secret = string(plain)
	}
	return z, p, nil
}
