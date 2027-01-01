package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"homelab-gateway/internal/audit"
)

var _ CertificateRepository = (*CertificateStore)(nil)

func (c *CertificateStore) AccountKey(ctx context.Context, candidate []byte) ([]byte, error) {
	if _, err := x509.ParsePKCS8PrivateKey(candidate); err != nil {
		return nil, errors.New("ACME 账户密钥格式不正确")
	}
	purpose := fmt.Sprintf("account/%t", c.staging)
	if _, err := c.db.ExecContext(ctx, `INSERT INTO acme_accounts(staging,key_cipher)
        VALUES ($1,$2) ON CONFLICT (staging) DO NOTHING`, c.staging, c.seal(purpose, 0, candidate)); err != nil {
		return nil, err
	}
	var sealed []byte
	if err := c.db.QueryRowContext(ctx, "SELECT key_cipher FROM acme_accounts WHERE staging=$1", c.staging).Scan(&sealed); err != nil {
		return nil, err
	}
	return c.open(purpose, 0, sealed)
}

// A single statement claims a pending request, due renewal, failed order or
// expired lease. No database transaction is held during network operations.
func (c *CertificateStore) ClaimOrder(ctx context.Context) (Certificate, error) {
	return scanCertificate(c.db.QueryRowContext(ctx, `UPDATE certificates c SET status='issuing',
        attempt=attempt+1,last_error='',next_attempt=now()+interval '30 minutes'
        WHERE id=(SELECT id FROM certificates WHERE staging=$1 AND method IN ('http-01','dns-01') AND next_attempt<=now()
                  ORDER BY next_attempt,id LIMIT 1 FOR UPDATE SKIP LOCKED)
        RETURNING `+certificateColumns, c.staging))
}

func (c *CertificateStore) RetryCertificate(ctx context.Context, id int64) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	err = tx.QueryRowContext(ctx, `UPDATE certificates SET status='pending',last_error='',next_attempt=now()
        WHERE id=$1 AND staging=$2 AND method IN ('http-01','dns-01')
          AND (status IN ('failed','ready') OR (status='issuing' AND next_attempt<=now()))
        RETURNING name`, id, c.staging).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return certInput("证书不可重试，请检查环境或稍候再试")
	}
	if err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, 0, name)
}

func (c *CertificateStore) FailOrder(ctx context.Context, order Certificate, safeMessage string) error {
	if order.Staging != c.staging {
		return sql.ErrNoRows
	}
	var id int64
	return c.db.QueryRowContext(ctx, `UPDATE certificates SET status='failed',
        last_error=left($4,512),next_attempt=now()+interval '6 hours'
        WHERE id=$1 AND staging=$2 AND attempt=$3 AND status='issuing' AND next_attempt>now()
        RETURNING id`, order.ID, c.staging, order.Attempt, safeMessage).Scan(&id)
}

func validIssuedNames(cert *x509.Certificate, names []string) bool {
	if cert.IsCA || len(cert.IPAddresses) != 0 || len(cert.URIs) != 0 || len(cert.EmailAddresses) != 0 || len(cert.DNSNames) != len(names) {
		return false
	}
	expected := make(map[string]bool, len(names))
	for _, name := range names {
		expected[name] = true
	}
	for _, name := range cert.DNSNames {
		name = canonicalDNS(name)
		if !expected[name] {
			return false
		}
		delete(expected, name)
	}
	return len(expected) == 0
}

// Short-lived certificates are renewed after two thirds of their lifetime,
// avoiding an immediate renewal loop for lifetimes shorter than 30 days.
func renewalTime(notBefore, expires time.Time) time.Time {
	return expires.Add(-min(30*24*time.Hour, expires.Sub(notBefore)/3))
}

func (c *CertificateStore) CompleteOrder(ctx context.Context, order Certificate, chainPEM, keyPEM []byte, expires time.Time) error {
	if order.Staging != c.staging {
		return sql.ErrNoRows
	}
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	now := time.Now()
	if err != nil || pair.Leaf == nil || !expires.Equal(pair.Leaf.NotAfter) || now.Before(pair.Leaf.NotBefore) || !now.Before(expires) || !validIssuedNames(pair.Leaf, order.Domains) {
		return errors.New("签发结果与订单域名、密钥或有效期不符")
	}
	renewAt := renewalTime(pair.Leaf.NotBefore, expires)
	chain := c.seal(materialPurpose(order, "chain"), order.ID, chainPEM)
	key := c.seal(materialPurpose(order, "key"), order.ID, keyPEM)
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(ctx, `UPDATE certificates SET status='ready',last_error='',not_after=$4,
        next_attempt=$5,chain_cipher=$6,key_cipher=$7
        WHERE id=$1 AND staging=$2 AND attempt=$3 AND status='issuing' AND next_attempt>now()
          AND kind=$8 AND domains=$9::text[]
        RETURNING id`, order.ID, c.staging, order.Attempt, expires, renewAt, chain, key, order.Kind, order.Domains).Scan(&id)
	if err != nil {
		return err
	}
	// A superseded or manually cancelled request may still complete, but
	// can no longer change an existing site's redirect or certificate.
	if _, err = tx.ExecContext(ctx, `UPDATE site_https SET certificate_id=pending_certificate_id,
        force_https=pending_force_https,pending_certificate_id=NULL,pending_force_https=false
        WHERE pending_certificate_id=$1 AND staging=$2`, id, c.staging); err != nil {
		return err
	}
	return tx.Commit()
}
