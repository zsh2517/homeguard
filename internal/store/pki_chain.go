package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"time"

	"homelab-gateway/internal/audit"
)

const maxPKIChain = 16

func decodePKIChain(raw []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	raw = bytes.TrimSpace(raw)
	for len(raw) > 0 {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(raw[:len(raw)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, certInput("证书字段只接受 PEM 格式的公开证书")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, certInput("证书格式无效")
		}
		out = append(out, cert)
		if len(out) > maxPKIChain {
			return nil, certInput("每条证书链最多包含 16 张证书")
		}
		raw = bytes.TrimSpace(rest)
	}
	if len(out) == 0 {
		return nil, certInput("请上传或粘贴证书")
	}
	return out, nil
}

func encodePKIChain(chain []*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, cert := range chain {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return b.Bytes()
}

func pkiSelfSigned(cert *x509.Certificate) bool {
	// CheckSignatureFrom would require CA privileges even for a standalone
	// self-signed service certificate.
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func pkiIssuerOf(parent, child *x509.Certificate) bool {
	return bytes.Equal(parent.RawSubject, child.RawIssuer) && child.CheckSignatureFrom(parent) == nil
}

func checkPKIChain(chain []*x509.Certificate, kind string) error {
	if len(chain) == 0 || len(chain) > maxPKIChain {
		return certInput("证书链应包含 1 至 16 张证书")
	}
	leaf := chain[0]
	usage := x509.ExtKeyUsageAny
	switch kind {
	case "ca":
		if !leaf.IsCA || !leaf.BasicConstraintsValid {
			return certInput("请选择带 CA 标记的证书")
		}
	case "server", "client":
		if leaf.IsCA || (leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
			return certInput("应用证书必须允许数字签名，不能使用 CA 证书")
		}
		usage = x509.ExtKeyUsageServerAuth
		if kind == "client" {
			usage = x509.ExtKeyUsageClientAuth
		}
	case "trust":
		usage = x509.ExtKeyUsageServerAuth
	default:
		return certInput("证书类型无效")
	}
	now := time.Now()
	seen := map[string]bool{}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for i, cert := range chain {
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return certInput("证书或上级证书已过期或尚未生效")
		}
		if seen[string(cert.Raw)] {
			return certInput("证书链包含重复节点")
		}
		seen[string(cert.Raw)] = true
		if i > 0 {
			if !pkiIssuerOf(cert, chain[i-1]) {
				return certInput("签发关系验证失败，请按当前证书、各级上级证书的顺序提供匹配的证书链")
			}
			intermediates.AddCert(cert)
		}
	}
	// The last known issuer is an anchor *only* for this structural check.
	// Nothing from this pool becomes trusted for a real connection.
	roots.AddCert(chain[len(chain)-1])
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}})
	if err != nil {
		return certInput("证书用途、名称约束或签发路径不符合要求")
	}
	return nil
}

type pkiIssuer struct {
	ID         int64
	Name, Kind string
	Cert       *x509.Certificate
}

// Index public issuers only. A trust upload may contain an intermediate
// that is absent from an identity supplied earlier.
func (c *CertificateStore) pkiPool(ctx context.Context, db pkiReader, all bool) ([]pkiIssuer, error) {
	rows, err := db.QueryContext(ctx, `SELECT id,kind,name,to_json(domains),chain_cipher FROM certificates
   WHERE staging=$1 AND chain_cipher IS NOT NULL AND ($2 OR kind IN ('ca','trust')) ORDER BY id`, c.staging, all)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pool []pkiIssuer
	for rows.Next() {
		var meta Certificate
		meta.Staging = c.staging
		var names, encrypted []byte
		if err = rows.Scan(&meta.ID, &meta.Kind, &meta.Name, &names, &encrypted); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(names, &meta.Domains); err != nil {
			return nil, err
		}
		raw, err := c.open(materialPurpose(meta, "chain"), meta.ID, encrypted)
		if err != nil {
			return nil, err
		}
		certs, err := decodePKIChain(raw)
		if err != nil {
			return nil, err
		}
		for i, cert := range certs {
			id := meta.ID
			if i != 0 {
				id = 0
			} // A supplied intermediate might have no separate record.
			pool = append(pool, pkiIssuer{id, meta.Name, pkiKind(meta.Kind), cert})
		}
	}
	return pool, rows.Err()
}

// Resolve by actual issuer signatures. Prefer a complete valid path over
// a dead end when CAs have been cross-signed or share a subject name.
func resolvePKI(chain []*x509.Certificate, pool []pkiIssuer, kind string) ([]*x509.Certificate, string) {
	budget := 128
	var extend func([]*x509.Certificate) ([]*x509.Certificate, string)
	extend = func(path []*x509.Certificate) ([]*x509.Certificate, string) {
		last := path[len(path)-1]
		if pkiSelfSigned(last) {
			return path, ""
		}
		if len(path) >= maxPKIChain || budget <= 0 {
			return path, "证书链超过解析限制"
		}
		best, reason := path, "缺少上级证书"
		seen := map[string]bool{}
		for _, p := range pool {
			if p.Kind != "ca" && p.Kind != "trust" {
				continue
			}
			candidate := p.Cert
			if !bytes.Equal(last.RawIssuer, candidate.RawSubject) || seen[string(candidate.Raw)] {
				continue
			}
			seen[string(candidate.Raw)] = true
			if len(best) == len(path) {
				reason = "存在同名证书，但签名或用途不符"
			}
			if !pkiIssuerOf(candidate, last) {
				continue
			}
			if slices.ContainsFunc(path, candidate.Equal) {
				reason = "上级证书构成循环"
				continue
			}
			next := append(slices.Clone(path), candidate)
			if err := checkPKIChain(next, kind); err != nil {
				if len(best) == len(path) {
					reason = err.Error()
				}
				continue
			}
			budget--
			resolved, problem := extend(next)
			if problem == "" {
				return resolved, ""
			}
			if len(resolved) > len(best) {
				best, reason = resolved, problem
			}
			if budget <= 0 {
				break
			}
		}
		return best, reason
	}
	return extend(chain)
}

func pkiHandshake(chain []*x509.Certificate) []byte {
	// The peer already needs a trust anchor. Keep all intermediates, including
	// a partial chain's last known issuer. Never strip a self-signed leaf.
	if len(chain) > 1 && pkiSelfSigned(chain[len(chain)-1]) {
		chain = chain[:len(chain)-1]
	}
	return encodePKIChain(chain)
}

func (c *CertificateStore) pkiIdentityChain(ctx context.Context, db pkiReader, chain []*x509.Certificate, kind string) ([]byte, error) {
	if err := checkPKIChain(chain, kind); err != nil {
		return nil, err
	}
	if !pkiSelfSigned(chain[len(chain)-1]) {
		pool, err := c.pkiPool(ctx, db, false)
		if err != nil {
			return nil, err
		}
		chain, _ = resolvePKI(chain, pool, kind)
	}
	return pkiHandshake(chain), nil
}

type PKILink struct {
	ID         int64
	Kind, Name string
}

type PKIChainNode struct {
	Subject, Issuer, Fingerprint, Usage string
	From, Until                         time.Time
	SelfSigned, Provided                bool
	Links                               []PKILink
}

type PKIReference struct {
	NodeID        int64
	Name, Purpose string
}

type PKIDetail struct {
	ID                          int64
	Kind, Name, Method, Problem string
	Provided                    int
	Chain                       []PKIChainNode
	Children                    []PKILink
	References                  []PKIReference
}

func pkiUsage(cert *x509.Certificate) string {
	var usages []string
	if cert.IsCA {
		usages = append(usages, "CA")
	}
	for _, u := range cert.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageServerAuth:
			usages = append(usages, "服务器认证")
		case x509.ExtKeyUsageClientAuth:
			usages = append(usages, "客户端认证")
		case x509.ExtKeyUsageAny:
			usages = append(usages, "所有用途")
		default:
			usages = append(usages, fmt.Sprintf("EKU %d", u))
		}
	}
	if len(usages) == 0 {
		return "未限制扩展用途"
	}
	return strings.Join(usages, "、")
}

func (c *CertificateStore) PKIDetail(ctx context.Context, id int64) (PKIDetail, error) {
	var d PKIDetail
	rec, err := c.pkiRecord(ctx, c.db, id, "", "")
	if err != nil {
		return d, err
	}
	pool, err := c.pkiPool(ctx, c.db, true)
	if err != nil {
		return d, err
	}
	d.ID, d.Name, d.Kind, d.Method, d.Provided = id, rec.Name, pkiKind(rec.Kind), rec.Method, len(rec.chain)
	chain, problem := resolvePKI(rec.chain, pool, d.Kind)
	d.Problem = problem
	if err = checkPKIChain(chain, d.Kind); err != nil {
		d.Problem = err.Error()
	}
	for i, cert := range chain {
		node := PKIChainNode{
			Subject: cert.Subject.String(), Issuer: cert.Issuer.String(), Fingerprint: fmt.Sprintf("%X", sha256.Sum256(cert.Raw)),
			From: cert.NotBefore, Until: cert.NotAfter, Usage: pkiUsage(cert), SelfSigned: pkiSelfSigned(cert), Provided: i < d.Provided,
		}
		for _, p := range pool {
			if p.ID == 0 || p.ID == id {
				continue
			}
			link := PKILink{p.ID, p.Kind, p.Name}
			if p.Cert.Equal(cert) {
				node.Links = append(node.Links, link)
			} else if i == 0 && cert.IsCA && pkiIssuerOf(cert, p.Cert) {
				d.Children = append(d.Children, link)
			}
		}
		d.Chain = append(d.Chain, node)
	}
	rows, err := c.db.QueryContext(ctx, `SELECT g.id,g.name,r.purpose FROM gateway_l4_certificates r
      JOIN gateway_nodes g ON g.id=r.node_id WHERE r.cert_id=$1 AND g.deleted_at IS NULL ORDER BY g.id,r.purpose`, id)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var ref PKIReference
		if err = rows.Scan(&ref.NodeID, &ref.Name, &ref.Purpose); err != nil {
			return d, err
		}
		d.References = append(d.References, ref)
	}
	return d, rows.Err()
}

func (c *CertificateStore) PKIPublic(ctx context.Context, id int64) ([]byte, error) {
	rec, err := c.pkiRecord(ctx, c.db, id, "", "")
	if err != nil {
		return nil, err
	}
	return encodePKIChain(rec.chain[:1]), nil
}

func (c *CertificateStore) PKIAppend(ctx context.Context, id int64, raw []byte) error {
	parents, err := decodePKIChain(raw)
	if err != nil {
		return err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rec, err := c.pkiRecord(ctx, tx, id, "", "FOR UPDATE")
	if err != nil {
		return err
	}
	if rec.Method != "imported" && rec.Method != "local" {
		return certInput("ACME 证书的链由签发服务管理")
	}
	chain := append(rec.chain, parents...)
	if err := checkPKIChain(chain, pkiKind(rec.Kind)); err != nil {
		return err
	}
	encrypted := c.seal(materialPurpose(rec.Certificate, "chain"), id, encodePKIChain(chain))
	if _, err = tx.ExecContext(ctx, `UPDATE certificates SET chain_cipher=$2 WHERE id=$1`, id, encrypted); err != nil {
		return err
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("appended_certificates=%d", len(parents)))
	return audit.CommitManagement(ctx, tx, id, 0, rec.Name)
}
