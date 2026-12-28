package certissuer

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/libdns/alidns"
	"github.com/libdns/cloudflare"
	"github.com/libdns/libdns"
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
		return &dnsPod{key: p.AccessKey, secret: p.Secret}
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
	kind     string
	log      *slog.Logger
}

func dnsAction(kind string, appendRecord bool) string {
	var add, remove string
	switch kind {
	case "tencentcloud":
		add, remove = "CreateRecord", "DeleteRecord"
	case "alidns":
		add, remove = "AddDomainRecord", "DeleteDomainRecord"
	case "cloudflare":
		add, remove = "CreateDNSRecord", "DeleteDNSRecord"
	case "dynadot":
		add, remove = "AddDNS", "DeleteDNS"
	default:
		add, remove = "append", "delete"
	}
	if appendRecord {
		return add
	}
	return remove
}

// One solver per order. acmez presents all authorizations before polling;
// pin the credentials, zone and provider-assigned IDs for each cleanup.
type dnsSolver struct {
	*issuer
	writes     map[string]dnsWrite
	propagated bool
}

func challengeID(ch acme.Challenge) string {
	return ch.DNS01TXTRecordName() + "/" + ch.KeyAuthorization
}

func (s *dnsSolver) Present(ctx context.Context, ch acme.Challenge) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	name := strings.ToLower(ch.DNS01TXTRecordName())
	l := logger(ctx).With("record", logName(name), "record_type", "TXT")
	l.Info("certificate.dns.resolve")
	zone, cred, err := s.repo.ResolveDNS(ctx, name)
	if err != nil || zone.Domain == "" || (name != zone.Domain && !strings.HasSuffix(name, "."+zone.Domain)) {
		d := describe(err, "zone_lookup")
		if err == nil {
			d.reason = "zone_mismatch"
		}
		d.fields(l).Error("certificate.dns.resolve_failed")
		return explained{d, "DNS-01 未找到可用的域名配置，请检查域名管理和 DNS 凭据。"}
	}
	l = l.With("zone", logName(zone.Domain))
	p := s.provider(cred)
	if p == nil {
		l.Error("certificate.dns.resolve_failed", "reason", "provider_unavailable")
		return safeError("DNS 提供商未启用。")
	}
	switch cred.Kind {
	case "cloudflare", "alidns", "tencentcloud", "dynadot":
		l = l.With("provider", cred.Kind)
	}
	l.Info("certificate.dns.resolved")
	fqdn := zone.Domain + "."
	ttl := 120 * time.Second
	if cred.Kind == "alidns" || cred.Kind == "tencentcloud" {
		ttl = 600 * time.Second // Free-tier DNS accounts may reject shorter TTLs.
	}
	txt := libdns.TXT{Name: libdns.RelativeName(name, fqdn), Text: ch.DNS01KeyAuthorization(), TTL: ttl}
	add := l.With("action", dnsAction(cred.Kind, true), "ttl_seconds", int(ttl.Seconds()))
	add.Info("certificate.dns.append")
	result, err := p.AppendRecords(context.WithValue(ctx, loggerKey{}, add), fqdn, []libdns.Record{txt})
	if len(result) == 1 && result[0] != nil {
		saved := result[0].RR()
		if saved.Type == "TXT" && saved.Name == txt.Name && saved.Data == txt.Text {
			s.writes[challengeID(ch)] = dnsWrite{p, fqdn, result[0], cred.Kind, l}
			s.propagated = false
			if err == nil {
				add.Info("certificate.dns.append_verified")
				return nil
			}
		}
	}
	d := providerFailure(cred.Kind, err)
	if err == nil && len(result) == 1 {
		d.reason = "record_mismatch"
	}
	d.fields(add).Error("certificate.dns.append_failed")
	return explained{d, "DNS-01 未能添加 TXT 记录，请检查 DNS 凭据、区域和记录写入权限。"}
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
	l := write.log.With("action", dnsAction(write.kind, false))
	l.Info("certificate.dns.cleanup")
	cleanup = context.WithValue(cleanup, loggerKey{}, l)
	var d diagnostic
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
			s.propagated = false
			l.Info("certificate.dns.cleaned", "try", i+1)
			return nil
		}
		d = providerFailure(write.kind, err)
		d.fields(l).Warn("certificate.dns.cleanup_unconfirmed", "try", i+1)
	}
	d.fields(l).Error("certificate.dns.cleanup_failed")
	return explained{d, "DNS-01 临时记录清理失败。"}
}
