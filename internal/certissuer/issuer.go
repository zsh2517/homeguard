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
	dns       txtResolver
}

func newIssuer(repo store.CertificateRepository, publisher HTTPPublisher) *issuer {
	directory := productionDirectory
	if repo.IsStaging() {
		directory = stagingDirectory
	}
	return &issuer{
		repo: repo, publisher: publisher,
		ca:       &acme.Client{Directory: directory, HTTPClient: &http.Client{Timeout: 45 * time.Second}},
		provider: newProvider,
		dns:      txtResolver{servers: authoritativeServers, query: authoritativeTXT, system: net.DefaultResolver.LookupTXT},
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
			describe(err, "queue_unavailable").fields(logger(ctx)).Error("certificate.queue.failed")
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
	ctx = orderContext(ctx, order)
	l := logger(ctx)
	l.Info("certificate.order.started", "domain_count", len(order.Domains))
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
				l.Warn("certificate.order.superseded")
				return
			}
			describe(e, "validation_or_storage").fields(l).Error("certificate.order.store_failed")
			err = safeError("证书校验或保存失败，请检查有效期、域名和证书存储配置。")
		}
	}
	if err != nil {
		describe(err, "issuance_failed").fields(l).Error("certificate.order.failed")
		if e := w.repo.FailOrder(finish, order, publicError(err)); e != nil {
			describe(e, "storage_error").fields(l).Error("certificate.order.failure_not_saved")
		}
		return
	}
	l.Info("certificate.order.stored", "expires", expiry)
	if err := w.publisher.NotifyAndWait(finish); err != nil {
		describe(err, "ack_pending").fields(l).Warn("certificate.order.publish_pending")
		return
	}
	l.Info("certificate.order.published")
}

// Do not forward API, DNS or database errors to the console or logs. Some
// providers include signed requests, credentials or validation data in errors.
type safeError string

func (e safeError) Error() string { return string(e) }

func publicError(err error) string {
	var detail explained
	var safe safeError
	var problem acme.Problem
	switch {
	case errors.As(err, &detail):
		return detail.Error()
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
		describe(err, "account_storage").fields(logger(ctx)).Error("certificate.acme.account_key_failed")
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
	l := logger(ctx)
	var solver acmez.Solver
	switch {
	case order.Staging != w.repo.IsStaging():
		l.Error("certificate.order.invalid", "reason", "environment_mismatch")
		return nil, nil, time.Time{}, safeError("申请环境已变更，请重新创建证书。")
	case order.Method == acme.ChallengeTypeDNS01:
		solver = &dnsSolver{issuer: w, writes: make(map[string]dnsWrite)}
	case order.Method == acme.ChallengeTypeHTTP01 && order.Kind == "fixed":
		solver = httpSolver{w.publisher}
	default:
		l.Error("certificate.order.invalid", "reason", "method_mismatch")
		return nil, nil, time.Time{}, safeError("证书类型与验证方式不匹配。")
	}
	// Register exactly one solver so retries cannot switch challenge methods.
	client := acmez.Client{Client: w.ca, ChallengeSolvers: map[string]acmez.Solver{order.Method: solver}}
	l.Info("certificate.acme.account")
	acct, err := w.account(ctx)
	if err != nil {
		describe(err, "account_failed").fields(l).Error("certificate.acme.account_failed")
		return nil, nil, time.Time{}, err
	}
	l.Info("certificate.acme.account_ready")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	l.Info("certificate.acme.obtain")
	certs, err := client.ObtainCertificateForSANs(ctx, acct, key, order.Domains)
	if err != nil {
		describe(err, "acme_failed").fields(l).Error("certificate.acme.obtain_failed")
		return nil, nil, time.Time{}, err
	}
	if len(certs) == 0 {
		l.Error("certificate.acme.obtain_failed", "reason", "missing_certificate")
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
		l.Error("certificate.acme.obtain_failed", "reason", "invalid_key_pair")
		clear(encoded)
		return nil, nil, time.Time{}, safeError("签发结果与申请密钥不匹配。")
	}
	l.Info("certificate.acme.obtained")
	return chain, encoded, pair.Leaf.NotAfter, nil
}

type httpSolver struct{ publisher HTTPPublisher }

func (s httpSolver) Present(ctx context.Context, ch acme.Challenge) error {
	l := logger(ctx).With("domain", logName(ch.Identifier.Value))
	l.Info("certificate.http.present")
	if err := s.publisher.PresentHTTP(ctx, ch.Identifier.Value, ch.Token, ch.KeyAuthorization); err != nil {
		d := gatewayFailure(err)
		d.fields(l).Error("certificate.http.present_failed")
		return explained{d, "HTTP-01 挑战分发失败，请检查站点分配、网关版本、连接及响应。"}
	}
	l.Info("certificate.http.presented")
	return nil
}

func (s httpSolver) CleanUp(ctx context.Context, ch acme.Challenge) error {
	l := logger(ctx).With("domain", logName(ch.Identifier.Value))
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.publisher.CleanUpHTTP(cleanup, ch.Identifier.Value, ch.Token); err != nil {
		d := gatewayFailure(err)
		d.fields(l).Warn("certificate.http.cleanup_pending")
		return explained{d, "HTTP-01 挑战清理待确认。"}
	}
	l.Info("certificate.http.cleaned")
	return nil
}
