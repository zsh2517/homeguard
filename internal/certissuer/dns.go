package certissuer

import (
	"context"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/libdns/alidns"
	"github.com/libdns/cloudflare"
	"github.com/libdns/libdns"
	"github.com/libdns/tencentcloud"
	"github.com/mholt/acmez/v3/acme"

	"homelab-gateway/internal/store"
)

// Never use an RRset replacement API. The base domain, its wildcard and
// unrelated clients can all have live challenges at the very same owner name.
type dnsRecords interface {
	libdns.RecordAppender
	libdns.RecordDeleter
}

func newProvider(p store.DNSProvider) dnsRecords {
	switch p.Kind {
	case "cloudflare":
		return &cloudflare.Provider{APIToken: p.Secret}
	case "alidns":
		return &alidns.Provider{CredentialInfo: alidns.CredentialInfo{AccessKeyID: p.AccessKey, AccessKeySecret: p.Secret}}
	case "tencentcloud":
		// Empty region selects the domestic DNSPod API, dnspod.tencentcloudapi.com.
		return &tencentcloud.Provider{SecretId: p.AccessKey, SecretKey: p.Secret}
	case "dynadot":
		return &dynadot{key: p.AccessKey, secret: p.Secret}
	default:
		return nil
	}
}

type dnsWrite struct {
	provider dnsRecords
	zone     string
	record   libdns.Record
}

// One solver per order. acmez presents all authorizations before polling;
// pin the credentials, zone and provider-assigned IDs for each cleanup.
type dnsSolver struct {
	*issuer
	writes map[string]dnsWrite
}

func challengeID(ch acme.Challenge) string {
	return ch.DNS01TXTRecordName() + "/" + ch.KeyAuthorization
}

func (s *dnsSolver) Present(ctx context.Context, ch acme.Challenge) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	name := strings.ToLower(ch.DNS01TXTRecordName())
	zone, cred, err := s.repo.ResolveDNS(ctx, name)
	if err != nil || zone.Domain == "" || (name != zone.Domain && !strings.HasSuffix(name, "."+zone.Domain)) {
		return safeError("DNS-01 未找到可用的域名配置，请检查域名管理和 DNS 凭据。")
	}
	p := s.provider(cred)
	if p == nil {
		return safeError("DNS 提供商未启用。")
	}
	fqdn := zone.Domain + "."
	ttl := 120 * time.Second
	if cred.Kind == "alidns" || cred.Kind == "tencentcloud" {
		ttl = 600 * time.Second // Free-tier DNS accounts may reject shorter TTLs.
	}
	txt := libdns.TXT{Name: libdns.RelativeName(name, fqdn), Text: ch.DNS01KeyAuthorization(), TTL: ttl}
	result, err := p.AppendRecords(ctx, fqdn, []libdns.Record{txt})
	if len(result) == 1 && result[0] != nil {
		saved := result[0].RR()
		if saved.Type == "TXT" && saved.Name == txt.Name && saved.Data == txt.Text {
			s.writes[challengeID(ch)] = dnsWrite{p, fqdn, result[0]}
			if err == nil {
				return nil
			}
		}
	}
	return safeError("DNS-01 未能添加 TXT 记录，请检查 DNS 凭据、区域和记录写入权限。")
}

func (s *dnsSolver) Wait(ctx context.Context, ch acme.Challenge) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Minute)
	defer cancel()
	// Use the controller's configured resolver, with an absolute name so local
	// search suffixes can never satisfy the propagation check.
	name := ch.DNS01TXTRecordName() + "."
	want := ch.DNS01KeyAuthorization()
	for {
		values, err := s.lookupTXT(ctx, name)
		if err == nil && slices.Contains(values, want) {
			return nil
		}
		select {
		case <-ctx.Done():
			return safeError("DNS-01 等待 TXT 记录传播超时，请检查公网解析与授权区域。")
		case <-time.After(5 * time.Second):
		}
	}
}

func (s *dnsSolver) CleanUp(ctx context.Context, ch acme.Challenge) error {
	id := challengeID(ch)
	write, ok := s.writes[id]
	if !ok {
		return nil
	}
	// A cancelled order must still get a chance to remove its own TXT value.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
retry:
	for i := 0; i < 3; i++ {
		if i > 0 {
			select {
			case <-cleanup.Done():
				break retry
			case <-time.After(time.Second):
			}
		}
		removed, err := write.provider.DeleteRecords(cleanup, write.zone, []libdns.Record{write.record})
		// An empty result can also mean a provider's lookup failed before
		// the delete. Retry instead of silently accepting unconfirmed cleanup.
		if err == nil && len(removed) == 1 {
			delete(s.writes, id)
			return nil
		}
	}
	log.Printf("DNS-01 TXT cleanup failed for %s; check provider permissions", ch.DNS01TXTRecordName())
	return safeError("DNS-01 临时记录清理失败。")
}
