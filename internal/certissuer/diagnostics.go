package certissuer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/mholt/acmez/v3/acme"
	"homelab-gateway/internal/store"
)

type loggerKey struct{}

func orderContext(ctx context.Context, order store.Certificate) context.Context {
	method := order.Method
	if method != "dns-01" && method != "http-01" {
		method = "unknown"
	}
	return context.WithValue(ctx, loggerKey{}, slog.Default().With(
		"cert_id", order.ID, "attempt", order.Attempt, "method", method, "staging", order.Staging,
	))
}

func logger(ctx context.Context) *slog.Logger {
	if l, ok := ctx.Value(loggerKey{}).(*slog.Logger); ok {
		return l
	}
	return slog.Default()
}

// Never log upstream errors, arbitrary protocol fields, URLs or messages,
// including at debug level. Only project known values into this type.
type diagnostic struct {
	reason, code, requestID string
	status                  int
}

func (d diagnostic) Error() string {
	if d.code != "" {
		return d.reason + "/" + d.code
	}
	return d.reason
}

func (d diagnostic) fields(l *slog.Logger) *slog.Logger {
	if d.status >= 100 && d.status <= 599 {
		l = l.With("http_status", d.status)
	}
	if d.requestID != "" {
		l = l.With("request_id", d.requestID)
	}
	if d.code != "" {
		l = l.With("remote_code", d.code)
	}
	if d.reason != "" {
		l = l.With("reason", d.reason)
	}
	return l
}

type explained struct {
	diagnostic
	message safeError
}

func (e explained) Error() string { return string(e.message) + " (" + e.diagnostic.Error() + ")" }

var (
	uuidPattern  = regexp.MustCompile("^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$")
	ownerPattern = regexp.MustCompile("^(?:_acme-challenge[.])?[a-zA-Z0-9.-]{1,253}$")
	offline      = regexp.MustCompile("^HTTP-01 入口节点 #[0-9]+ 离线或不支持挑战$")
	// Pinned libdns versions flatten errors to strings. Capture only the
	// status and (Cloudflare only) the numeric first error code, never text.
	cloudflareFailure = regexp.MustCompile("^got (?:error status|errors): HTTP ([1-5][0-9]{2}): \\[\\{Code:([0-9]{1,6}) Message:")
	aliFailure        = regexp.MustCompile("^there is something error when '(?:AppendRecords|DeleteRecords)': caused at record named '[a-zA-Z0-9_@.-]+': get error status: HTTP ([1-5][0-9]{2}):")
)

func logName(name string) string {
	if ownerPattern.MatchString(name) {
		return name
	}
	return "invalid"
}

func responseMeta(status int, requestID, key, secret string) diagnostic {
	d := diagnostic{status: status}
	if uuidPattern.MatchString(requestID) && !strings.EqualFold(requestID, key) && !strings.EqualFold(requestID, secret) {
		d.requestID = requestID
	}
	return d
}

func describe(err error, fallback string) diagnostic {
	var d diagnostic
	var safe explained
	var problem acme.Problem
	var dnsErr *net.DNSError
	var netErr net.Error
	var syntaxErr *json.SyntaxError
	switch {
	case errors.As(err, &safe):
		return safe.diagnostic
	case errors.As(err, &d):
		return d
	case errors.As(err, &problem):
		d.status = problem.Status
		d.reason = "acme_rejected"
		switch problem.Type {
		case acme.ProblemTypeBadCSR, acme.ProblemTypeBadNonce, acme.ProblemTypeCAA, acme.ProblemTypeConnection,
			acme.ProblemTypeDNS, acme.ProblemTypeIncorrectResponse, acme.ProblemTypeMalformed, acme.ProblemTypeRateLimited,
			acme.ProblemTypeRejectedIdentifier, acme.ProblemTypeServerInternal, acme.ProblemTypeTLS, acme.ProblemTypeUnauthorized,
			acme.ProblemTypeOrderNotReady, acme.ProblemTypeUnsupportedIdentifier, acme.ProblemTypeAccountDoesNotExist:
			d.code = strings.TrimPrefix(problem.Type, acme.ProblemTypeNamespace)
		}
	case errors.Is(err, context.Canceled):
		d.reason = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		d.reason = "timeout"
	case errors.Is(err, sql.ErrNoRows):
		d.reason = "not_found"
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		d.reason = "dns_not_found"
	case errors.As(err, &netErr):
		d.reason = "network"
		if netErr.Timeout() {
			d.reason = "timeout"
		}
	case errors.As(err, &syntaxErr):
		d.reason = "invalid_response"
	default:
		d.reason = fallback
	}
	return d
}

func (d *diagnostic) httpFailure() {
	switch d.status {
	case 401:
		d.reason = "authentication"
	case 403:
		d.reason = "permission_denied"
	case 404:
		d.reason = "not_found"
	case 429:
		d.reason = "rate_limit"
	default:
		switch {
		case d.status >= 500:
			d.reason = "provider_unavailable"
		case d.status >= 300:
			d.reason = "http_error"
		default:
			d.reason = "provider_rejected"
		}
	}
}

func providerFailure(kind string, err error) diagnostic {
	if err == nil {
		return diagnostic{reason: "unconfirmed_record"}
	}
	d := describe(err, "provider_failure")
	var match []string
	switch kind {
	case "cloudflare":
		match = cloudflareFailure.FindStringSubmatch(err.Error())
		if len(match) == 3 {
			d.code = match[2]
		}
		if strings.HasPrefix(err.Error(), "expected 1 zone, got ") {
			d.reason = "zone_lookup"
		}
	case "alidns":
		match = aliFailure.FindStringSubmatch(err.Error())
	}
	if len(match) > 1 {
		d.status, _ = strconv.Atoi(match[1])
		d.httpFailure()
	}
	return d
}

func gatewayFailure(err error) diagnostic {
	d := describe(err, "gateway_rejected")
	switch err.Error() {
	case "HTTP-01 需要域名对应已启用的站点":
		d.reason = "site_disabled_or_missing"
	case "HTTP-01 需要站点分配有效的入口节点":
		d.reason = "no_ingress"
	case "HTTP-01 等待入口节点确认超时":
		d.reason = "ack_timeout"
	case "HTTP-01 站点入口已变更", "HTTP-01 站点分配已变更":
		d.reason = "site_changed"
	case "HTTP-01 challenge unavailable":
		d.reason = "challenge_unavailable"
	default:
		if offline.MatchString(err.Error()) {
			d.reason = "gateway_offline_or_unsupported"
		}
	}
	return d
}
