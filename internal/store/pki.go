package store

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"homelab-gateway/internal/audit"
)

// PKIRepository is deliberately narrower than the management API. The caller
// chooses IDs from rules assigned to the node, never from a node request.
type PKIRepository interface {
	PKIList(context.Context) ([]PKIItem, error)
	PKIMaterial(ctx context.Context, nodeID, id int64, kind string) (NodeCertificate, error)
}

type PKIItem struct {
	ID                                int64
	Name, Kind, Method                string
	Usable, HasKey, Default, Wildcard bool
	NotAfter                          time.Time
	NodeIDs                           []int64
}

// PKIRequest is write-only. UI models must never contain the submitted PEM.
type PKIRequest struct {
	Name, Kind               string
	CommonName, Organization string
	Hosts                    []string
	Days                     int
	CAID                     int64
	Default                  bool
	Chain, Key               []byte `json:"-"`
}

func pkiKind(kind string) string {
	if kind == "fixed" || kind == "wildcard" {
		return "server"
	}
	return kind
}

func (c *CertificateStore) PKIList(ctx context.Context) ([]PKIItem, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT c.id,c.name,c.kind,c.method,c.not_after,
        c.key_cipher IS NOT NULL,c.default_ca,
        (SELECT coalesce(json_agg(a.node_id ORDER BY a.node_id),'[]') FROM certificate_nodes a
         JOIN gateway_nodes n ON n.id=a.node_id AND n.deleted_at IS NULL WHERE a.certificate_id=c.id)
     FROM certificates c WHERE staging=$1 ORDER BY c.id DESC`, c.staging)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []PKIItem
	for rows.Next() {
		var i PKIItem
		var t sql.NullTime
		var grants []byte
		if err := rows.Scan(&i.ID, &i.Name, &i.Kind, &i.Method, &t, &i.HasKey, &i.Default, &grants); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(grants, &i.NodeIDs); err != nil {
			return nil, err
		}
		i.Wildcard = i.Kind == "wildcard"
		i.Kind = pkiKind(i.Kind)
		i.NotAfter = t.Time
		i.Usable = time.Now().Before(i.NotAfter)
		items = append(items, i)
	}
	return items, rows.Err()
}

type pkiRecord struct {
	Certificate
	chain     []*x509.Certificate
	keyCipher []byte
}

// Reading a chain does not require reading its signing key. Only the CA
// signer and the two identity use cases may request an encrypted private key.
type pkiReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (c *CertificateStore) pkiRecord(ctx context.Context, db pkiReader, id int64, privateFor string, lock string) (pkiRecord, error) {
	var rec pkiRecord
	var names, chain []byte
	rec.Staging = c.staging
	err := db.QueryRowContext(ctx, `SELECT id,name,kind,method,to_json(domains),chain_cipher,
      CASE WHEN kind=$3 OR ($3='server' AND kind IN ('fixed','wildcard')) THEN key_cipher END
      FROM certificates WHERE id=$1 AND staging=$2 `+lock, id, c.staging, privateFor).
		Scan(&rec.ID, &rec.Name, &rec.Kind, &rec.Method, &names, &chain, &rec.keyCipher)
	if err != nil {
		return rec, err
	}
	if err = json.Unmarshal(names, &rec.Domains); err != nil {
		return rec, err
	}
	if len(chain) == 0 {
		return rec, certInput("证书尚未签发")
	}
	raw, err := c.open(materialPurpose(rec.Certificate, "chain"), id, chain)
	if err != nil {
		return rec, err
	}
	rec.chain, err = decodePKIChain(raw)
	return rec, err
}

func (c *CertificateStore) pkiKey(rec pkiRecord) ([]byte, crypto.Signer, error) {
	if len(rec.keyCipher) == 0 {
		return nil, nil, certInput("证书缺少私钥")
	}
	key, err := c.open(materialPurpose(rec.Certificate, "key"), rec.ID, rec.keyCipher)
	if err != nil {
		return nil, nil, err
	}
	signer, err := matchPKIKey(rec.chain[0], key)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	return key, signer, nil
}

func matchPKIKey(cert *x509.Certificate, key []byte) (crypto.Signer, error) {
	// A bundle of multiple keys, or bytes other than a single PEM key, should
	// never be passed on as the private key of an unrelated identity.
	key = bytes.TrimSpace(key)
	block, rest := pem.Decode(key)
	if block == nil || len(rest) > 0 || !bytes.HasPrefix(key, []byte("-----BEGIN ")) || bytes.Count(key, []byte("-----BEGIN ")) != 1 || len(block.Headers) > 0 {
		return nil, certInput("请提供一份未加密的 PEM 私钥")
	}
	pair, err := tls.X509KeyPair(encodePKIChain([]*x509.Certificate{cert}), key)
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if err != nil || !ok {
		return nil, certInput("私钥格式错误或与证书不匹配")
	}
	return signer, nil
}

// PKIMaterial deliberately has no CA signing role. A trust reference exports
// only the explicitly selected certificate, not every ancestor in the chain.
func (c *CertificateStore) PKIMaterial(ctx context.Context, nodeID, id int64, kind string) (NodeCertificate, error) {
	if c == nil {
		return NodeCertificate{}, certInput("请先配置证书加密密钥")
	}
	return c.pkiMaterial(ctx, c.db, nodeID, id, kind)
}

func (c *CertificateStore) pkiMaterial(ctx context.Context, db pkiReader, nodeID, id int64, kind string) (NodeCertificate, error) {
	var n NodeCertificate
	if c == nil || c.aead == nil || (kind != "server" && kind != "client" && kind != "trust") {
		return n, certInput("未启用证书管理或引用用途无效")
	}
	rec, err := c.pkiRecord(ctx, db, id, kind, "")
	if err != nil {
		return n, err
	}
	if pkiKind(rec.Kind) != kind && !(kind == "trust" && rec.Kind == "ca") {
		return n, certInput("证书用途与规则不匹配")
	}
	if rec.Kind == "wildcard" {
		var granted bool
		err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM certificate_nodes a
        JOIN gateway_nodes g ON a.node_id=g.id AND g.deleted_at IS NULL
        WHERE a.node_id=$1 AND a.certificate_id=$2)`, nodeID, id).Scan(&granted)
		if err != nil {
			return n, err
		}
		if !granted {
			return n, certInput("节点未获此泛解析证书的授权")
		}
	}
	if kind == "trust" {
		if err := checkPKIChain(rec.chain[:1], kind); err != nil {
			return n, err
		}
		return NodeCertificate{ID: id, Chain: encodePKIChain(rec.chain[:1])}, nil
	}
	chain, err := c.pkiIdentityChain(ctx, db, rec.chain, kind)
	if err != nil {
		return n, err
	}
	key, _, err := c.pkiKey(rec)
	if err != nil {
		return n, err
	}
	return NodeCertificate{ID: id, Chain: chain, Key: key, Hosts: slices.Clone(rec.Domains)}, nil
}

// PKIImport accepts chains with a missing parent, but never an unrelated or
// broken link. The exact supplied sequence remains separate from filled links.
func (c *CertificateStore) PKIImport(ctx context.Context, req PKIRequest) (int64, error) {
	if c == nil || c.aead == nil {
		return 0, certInput("请先配置证书加密密钥")
	}
	chain, err := decodePKIChain(req.Chain)
	if err != nil {
		return 0, err
	}
	if err = checkPKIChain(chain, req.Kind); err != nil {
		return 0, err
	}
	key := bytes.TrimSpace(req.Key)
	if req.Kind == "trust" && len(key) > 0 {
		return 0, certInput("信任证书只需公开证书，不接受私钥")
	}
	if len(key) > 0 {
		if req.Kind == "ca" && !canSignPKI(chain[0]) {
			return 0, certInput("CA 没有证书签发用途")
		}
		if _, err = matchPKIKey(chain[0], key); err != nil {
			return 0, err
		}
	} else if req.Default {
		return 0, certInput("默认签发 CA 必须有私钥")
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	return c.savePKI(ctx, tx, req, "imported", chain, key)
}

func canSignPKI(cert *x509.Certificate) bool {
	return cert.IsCA && cert.BasicConstraintsValid && (cert.KeyUsage == 0 || cert.KeyUsage&x509.KeyUsageCertSign != 0)
}

func setPKIHosts(t *x509.Certificate, hosts []string) error {
	if len(hosts) > 100 {
		return certInput("最多填写 100 个域名或 IP 地址")
	}
	for _, name := range hosts {
		if ip := net.ParseIP(name); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
			continue
		}
		name = canonicalDNS(name)
		base, wild := strings.CutPrefix(name, "*.")
		if len(name) > 253 || !(validCertDomain(base) || (!wild && dnsLabel.MatchString(base))) {
			return certInput("请填写有效域名或 IP 地址，通配符仅可用于最左一级")
		}
		if !slices.Contains(t.DNSNames, name) {
			t.DNSNames = append(t.DNSNames, name)
		}
	}
	return nil
}

// PKIIssue only creates roots and end-entity identities. An imported
// intermediate CA can sign identities but cannot create subordinate CAs.
func (c *CertificateStore) PKIIssue(ctx context.Context, req PKIRequest) (int64, error) {
	if c == nil || c.aead == nil {
		return 0, certInput("请先配置证书加密密钥")
	}
	cn, org := strings.TrimSpace(req.CommonName), strings.TrimSpace(req.Organization)
	if !certNameOK(cn) || (org != "" && !certNameOK(org)) || req.Days < 1 || req.Days > 3650 {
		return 0, certInput("请填写有效主体，有效期为 1 至 3650 天")
	}
	if len(req.Key) > 0 || len(req.Chain) > 0 {
		return 0, certInput("新建证书不接受已有证书或私钥")
	}
	now := time.Now().UTC().Truncate(time.Second)
	tpl := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(0, 0, req.Days), BasicConstraintsValid: true}
	if org != "" {
		tpl.Subject.Organization = []string{org}
	}
	switch req.Kind {
	case "ca":
		if req.CAID != 0 || len(req.Hosts) > 0 {
			return 0, certInput("只能新建自签根 CA")
		}
		tpl.IsCA = true
		tpl.MaxPathLenZero = true
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	case "server", "client":
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
		usage := x509.ExtKeyUsageClientAuth
		if req.Kind == "server" {
			usage = x509.ExtKeyUsageServerAuth
			if len(req.Hosts) == 0 {
				return 0, certInput("请至少填写一个服务器域名或 IP 地址")
			}
		}
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		if err := setPKIHosts(tpl, req.Hosts); err != nil {
			return 0, err
		}
	default:
		return 0, certInput("不支持签发此类证书")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return 0, err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	parent, signer := tpl, crypto.Signer(key)
	var issuers []*x509.Certificate
	if req.Kind != "ca" {
		if req.CAID == 0 {
			err = tx.QueryRowContext(ctx, `SELECT id FROM certificates WHERE staging=$1 AND default_ca FOR SHARE`, c.staging).Scan(&req.CAID)
			if errors.Is(err, sql.ErrNoRows) {
				return 0, certInput("请选择可用的签发 CA 或先指定默认 CA")
			}
			if err != nil {
				return 0, err
			}
		}
		rec, err := c.pkiRecord(ctx, tx, req.CAID, "ca", "FOR SHARE")
		if err != nil {
			return 0, err
		}
		if rec.Kind != "ca" || !canSignPKI(rec.chain[0]) {
			return 0, certInput("请选择有签发能力的 CA 证书")
		}
		if err = checkPKIChain(rec.chain, "ca"); err != nil {
			return 0, err
		}
		raw, k, err := c.pkiKey(rec)
		if err != nil {
			return 0, err
		}
		clear(raw)
		issuers = rec.chain
		parent, signer = issuers[0], k
		for _, issuer := range issuers {
			if tpl.NotAfter.After(issuer.NotAfter) {
				tpl.NotAfter = issuer.NotAfter
			}
			if tpl.NotBefore.Before(issuer.NotBefore) {
				tpl.NotBefore = issuer.NotBefore
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), signer)
	if err != nil {
		return 0, certInput("签发失败，请检查 CA 私钥与主体参数")
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return 0, err
	}
	chain := append([]*x509.Certificate{leaf}, issuers...)
	if err = checkPKIChain(chain, req.Kind); err != nil {
		return 0, err
	}
	derKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return 0, err
	}
	defer clear(derKey)
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: derKey})
	defer clear(out)
	return c.savePKI(ctx, tx, req, "local", chain, out)
}

func (c *CertificateStore) savePKI(ctx context.Context, tx *sql.Tx, req PKIRequest, method string, chain []*x509.Certificate, key []byte) (int64, error) {
	meta := Certificate{Name: strings.TrimSpace(req.Name), Staging: c.staging, Kind: req.Kind, Domains: []string{}}
	if !certNameOK(meta.Name) {
		return 0, certInput("证书名称需为 1 至 120 个字符")
	}
	if req.Default && req.Kind != "ca" {
		return 0, certInput("只能将 CA 设为默认签发证书")
	}
	if req.Kind == "server" {
		meta.Kind = "fixed"
		for _, dns := range chain[0].DNSNames {
			dns = canonicalDNS(dns)
			if strings.HasPrefix(dns, "*.") {
				meta.Kind = "wildcard"
			}
			meta.Domains = append(meta.Domains, dns)
		}
		for _, ip := range chain[0].IPAddresses {
			meta.Domains = append(meta.Domains, ip.String())
		}
	}
	if err := tx.QueryRowContext(ctx, `SELECT nextval('certificates_id_seq')`).Scan(&meta.ID); err != nil {
		return 0, err
	}
	encrypted := c.seal(materialPurpose(meta, "chain"), meta.ID, encodePKIChain(chain))
	var secret []byte
	if len(key) > 0 {
		secret = c.seal(materialPurpose(meta, "key"), meta.ID, key)
	}
	if req.Default {
		if _, err := tx.ExecContext(ctx, `UPDATE certificates SET default_ca=false WHERE staging=$1 AND default_ca`, c.staging); err != nil {
			return 0, err
		}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO certificates
    (id,name,kind,method,staging,domains,not_after,chain_cipher,key_cipher,default_ca,status,next_attempt)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'ready','infinity')`,
		meta.ID, meta.Name, meta.Kind, method, c.staging, meta.Domains, chain[0].NotAfter, encrypted, secret, req.Default)
	if err != nil {
		return 0, certDBError(err, "证书名称重复或默认 CA 已变更，请刷新后重试", "")
	}
	audit.ManagementSettings(ctx, fmt.Sprintf("kind=%s method=%s ca_id=%d default=%t", req.Kind, method, req.CAID, req.Default))
	return meta.ID, audit.CommitManagement(ctx, tx, meta.ID, 0, meta.Name)
}

func (c *CertificateStore) PKISetDefault(ctx context.Context, id int64) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE certificates SET default_ca=false WHERE staging=$1 AND default_ca`, c.staging); err != nil {
		return err
	}
	rec, err := c.pkiRecord(ctx, tx, id, "ca", "FOR UPDATE")
	if err != nil {
		return err
	}
	if rec.Kind != "ca" || !canSignPKI(rec.chain[0]) {
		return certInput("请选择有签发能力的 CA 证书")
	}
	if err = checkPKIChain(rec.chain, "ca"); err != nil {
		return err
	}
	key, _, err := c.pkiKey(rec)
	if err != nil {
		return err
	}
	clear(key)
	if _, err = tx.ExecContext(ctx, `UPDATE certificates SET default_ca=true WHERE id=$1`, id); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, id, 0, rec.Name)
}
