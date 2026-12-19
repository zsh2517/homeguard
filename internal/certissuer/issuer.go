// Package certissuer runs the controller's persistent certificate queue. It is
// the only component that uses ACME account keys or DNS credentials.
package certissuer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"

	"homelab-gateway/internal/store"
)

const (
	productionDirectory = "https://acme-v02.api.letsencrypt.org/directory"
	stagingDirectory    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// PresentHTTP returns only after the relevant gateways have acknowledged the
// challenge. NotifyAndWait republishes the new key pair after the DB commit.
type HTTPPublisher interface {
	PresentHTTP(ctx context.Context, domain, token, keyAuth string) error
	CleanUpHTTP(ctx context.Context, domain, token string) error
	NotifyAndWait(context.Context) error
}

type issuer struct {
	repo      store.CertificateRepository
	publisher HTTPPublisher
	ca        *acme.Client
	provider  func(store.DNSProvider) dnsRecords
	lookupTXT func(context.Context, string) ([]string, error)
}

func newIssuer(repo store.CertificateRepository, publisher HTTPPublisher) *issuer {
	directory := productionDirectory
	if repo.IsStaging() {
		directory = stagingDirectory
	}
	return &issuer{
		repo: repo, publisher: publisher,
		ca:       &acme.Client{Directory: directory, HTTPClient: &http.Client{Timeout: 45 * time.Second}},
		provider: newProvider, lookupTXT: net.DefaultResolver.LookupTXT,
	}
}

// Run claims both requested and due renewal orders. A serial worker limits
// concurrent DNS changes and ACME retries. No network request is made when idle.
func Run(ctx context.Context, repo store.CertificateRepository, publisher HTTPPublisher) {
	w := newIssuer(repo, publisher)
	for ctx.Err() == nil {
		order, err := repo.ClaimOrder(ctx)
		if err == nil {
			w.process(ctx, order)
			continue
		}
		delay := 3 * time.Second
		if !errors.Is(err, sql.ErrNoRows) {
			log.Print("certificate queue unavailable")
			delay = 30 * time.Second
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return
		}
	}
}

func (w *issuer) process(ctx context.Context, order store.Certificate) {
	// Stay comfortably inside the claim lease. Finish or release the claim even
	// on cancellation. The store checks Attempt against the current order.
	work, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	chain, key, expiry, err := w.issue(work, order)
	defer clear(key)
	finish, release := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer release()
	if err == nil {
		if e := w.repo.CompleteOrder(finish, order, chain, key, expiry); e != nil {
			// A deleted or superseded order must never affect a later attempt.
			if errors.Is(e, sql.ErrNoRows) {
				return
			}
			err = safeError("证书校验或保存失败，请检查有效期、域名和证书存储配置。")
		}
	}
	if err != nil {
		if e := w.repo.FailOrder(finish, order, publicError(err)); e != nil {
			log.Printf("certificate %d failure could not be recorded", order.ID)
		}
		return
	}
	if err := w.publisher.NotifyAndWait(finish); err != nil {
		log.Printf("certificate %d gateway acknowledgements pending", order.ID)
	}
}

// Do not forward API, DNS or database errors to the console or logs. Some
// providers include signed requests, credentials or validation data in errors.
type safeError string

func (e safeError) Error() string { return string(e) }

func publicError(err error) string {
	var safe safeError
	var problem acme.Problem
	switch {
	case errors.As(err, &safe):
		return safe.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "证书申请超时，请检查网络和验证记录。"
	case errors.Is(err, context.Canceled):
		return "证书申请中断，请重试。"
	case errors.As(err, &problem):
		switch problem.Type {
		case acme.ProblemTypeRateLimited:
			return "Let’s Encrypt 限制了申请频率，请稍后重试。"
		case acme.ProblemTypeCAA:
			return "请核对域名的 CAA 记录是否允许 Let’s Encrypt 签发。"
		case acme.ProblemTypeDNS:
			return "Let’s Encrypt 无法验证 DNS 解析，请核对公网记录。"
		case acme.ProblemTypeRejectedIdentifier:
			return "Let’s Encrypt 拒绝签发该域名，请检查域名是否受支持。"
		case acme.ProblemTypeConnection, acme.ProblemTypeUnauthorized, acme.ProblemTypeIncorrectResponse:
			return "Let’s Encrypt 验证失败，请核对公网 DNS、端口和挑战响应。"
		}
	}
	return "Let’s Encrypt 申请失败，请检查网络和验证配置后重试。"
}

func (w *issuer) account(ctx context.Context) (acme.Account, error) {
	candidate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return acme.Account{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(candidate)
	if err != nil {
		return acme.Account{}, err
	}
	defer clear(der)
	saved, err := w.repo.AccountKey(ctx, der)
	if err != nil {
		return acme.Account{}, safeError("无法读取 ACME 账户，请检查证书加密配置。")
	}
	defer clear(saved)
	k, err := x509.ParsePKCS8PrivateKey(saved)
	key, ok := k.(*ecdsa.PrivateKey)
	if err != nil || !ok {
		return acme.Account{}, safeError("ACME 账户密钥无效。")
	}
	// RFC 8555 §7.3: newAccount returns an existing account for the same key.
	return w.ca.NewAccount(ctx, acme.Account{PrivateKey: key, TermsOfServiceAgreed: true})
}

func (w *issuer) issue(ctx context.Context, order store.Certificate) ([]byte, []byte, time.Time, error) {
	var solver acmez.Solver
	switch {
	case order.Staging != w.repo.IsStaging():
		return nil, nil, time.Time{}, safeError("申请环境已变更，请重新创建证书。")
	case order.Method == acme.ChallengeTypeDNS01:
		solver = &dnsSolver{issuer: w, writes: make(map[string]dnsWrite)}
	case order.Method == acme.ChallengeTypeHTTP01 && order.Kind == "fixed":
		solver = httpSolver{w.publisher}
	default:
		return nil, nil, time.Time{}, safeError("证书类型与验证方式不匹配。")
	}
	// Register exactly one solver so retries cannot switch challenge methods.
	client := acmez.Client{Client: w.ca, ChallengeSolvers: map[string]acmez.Solver{order.Method: solver}}
	acct, err := w.account(ctx)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	certs, err := client.ObtainCertificateForSANs(ctx, acct, key, order.Domains)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	if len(certs) == 0 {
		return nil, nil, time.Time{}, safeError("签发结果缺少证书。")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	defer clear(der)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	chain := certs[0].ChainPEM
	pair, err := tls.X509KeyPair(chain, encoded)
	if err != nil || pair.Leaf == nil {
		clear(encoded)
		return nil, nil, time.Time{}, safeError("签发结果与申请密钥不匹配。")
	}
	return chain, encoded, pair.Leaf.NotAfter, nil
}

type httpSolver struct{ publisher HTTPPublisher }

func (s httpSolver) Present(ctx context.Context, ch acme.Challenge) error {
	if err := s.publisher.PresentHTTP(ctx, ch.Identifier.Value, ch.Token, ch.KeyAuthorization); err != nil {
		return safeError("HTTP-01 挑战分发失败，请检查站点分配、网关版本、连接及响应。")
	}
	return nil
}

func (s httpSolver) CleanUp(ctx context.Context, ch acme.Challenge) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.publisher.CleanUpHTTP(cleanup, ch.Identifier.Value, ch.Token); err != nil {
		log.Print("HTTP-01 challenge cleanup pending on gateways")
		return safeError("HTTP-01 挑战清理待确认。")
	}
	return nil
}
