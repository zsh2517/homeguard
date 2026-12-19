package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// The certificate encryption key is supplied only by the controller. It never
// shares the settings key stored in PostgreSQL or enters a gateway snapshot.
type CertificateStore struct {
	db      *sql.DB
	aead    cipher.AEAD
	staging bool
}

func NewCertificateStore(ctx context.Context, db *sql.DB, key []byte, staging bool) (*CertificateStore, error) {
	if len(key) != 32 {
		return nil, errors.New("证书加密密钥必须为 32 字节")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	c := &CertificateStore{db: db, aead: aead, staging: staging}
	// Bind the database to the first configured key before accepting writes.
	// Concurrent initializers must verify the same marker, never replace it.
	if _, err = db.ExecContext(ctx, `INSERT INTO certificate_key_check(singleton,marker)
        VALUES (true,$1) ON CONFLICT (singleton) DO NOTHING`, c.seal("key-check", 0, nil)); err != nil {
		return nil, err
	}
	var marker []byte
	if err = db.QueryRowContext(ctx, "SELECT marker FROM certificate_key_check WHERE singleton").Scan(&marker); err != nil {
		return nil, err
	}
	if _, err = c.open("key-check", 0, marker); err != nil {
		return nil, errors.New("证书密钥校验失败，请核对原控制面的密钥和数据库")
	}
	return c, nil
}

// Authenticate the purpose and row identity as well as the encrypted bytes.
// NewGCMWithRandomNonce prepends its own fresh nonce to every sealed value.
func certificateAAD(purpose string, id int64) []byte {
	return []byte(fmt.Sprintf("homeguard/certificates/v1/%s/%d", purpose, id))
}

func materialPurpose(cert Certificate, field string) string {
	return fmt.Sprintf("material/%t/%s/%s/%s", cert.Staging, cert.Kind, strings.Join(cert.Domains, ","), field)
}

func (c *CertificateStore) seal(purpose string, id int64, plain []byte) []byte {
	return c.aead.Seal(nil, nil, plain, certificateAAD(purpose, id))
}

func (c *CertificateStore) open(purpose string, id int64, data []byte) ([]byte, error) {
	if len(data) < c.aead.Overhead() {
		return nil, errors.New("证书或凭据密文无效")
	}
	plain, err := c.aead.Open(nil, nil, data, certificateAAD(purpose, id))
	if err != nil {
		return nil, errors.New("证书或凭据解密失败，请核对证书密钥")
	}
	return plain, nil
}
