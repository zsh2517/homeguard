package certissuer

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/tencentcloud"
)

// libdns/tencentcloud v1.4.3 discards Response.Error and RequestId, and
// considers DeleteRecord successful even for HTTP 200 application errors.
// Reuse its wire types and TC3 signing while checking the response ourselves.
type dnsPod struct{ key, secret string }

type dnsPodTXT struct {
	libdns.TXT
	id   uint64
	zone string
}

func (p *dnsPod) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	var added []libdns.Record
	for _, r := range records {
		txt, ok := r.(libdns.TXT)
		if !ok || txt.Text == "" {
			return added, diagnostic{reason: "invalid_record"}
		}
		input := tencentcloud.CreateModifyRecordRequest{
			Domain: strings.TrimSuffix(zone, "."), SubDomain: txt.Name, RecordType: "TXT", RecordLine: "默认",
			Value: txt.Text, TTL: int64(txt.TTL.Seconds()),
		}
		id, err := p.call(ctx, tencentcloud.CreateRecord, input)
		if err != nil {
			return added, err
		}
		added = append(added, dnsPodTXT{txt, id, zone})
	}
	return added, nil
}

func (p *dnsPod) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	var removed []libdns.Record
	for _, r := range records {
		saved, ok := r.(dnsPodTXT)
		if !ok || saved.id == 0 || saved.zone != zone {
			return removed, diagnostic{reason: "invalid_record_id"}
		}
		_, err := p.call(ctx, tencentcloud.DeleteRecord, tencentcloud.DeleteRecordRequest{
			Domain: strings.TrimSuffix(zone, "."), RecordId: saved.id,
		})
		if err != nil {
			return removed, err
		}
		removed = append(removed, r)
	}
	return removed, nil
}

func providerClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (p *dnsPod) call(ctx context.Context, action string, payload any) (uint64, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://dnspod.tencentcloudapi.com", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-TC-Version", "2021-03-23")
	tencentcloud.SignRequest(p.key, p.secret, "", req, action, string(body))
	resp, err := providerClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var result struct {
		Response *struct {
			RequestID string
			RecordID  uint64
			Error     *struct{ Code string }
		}
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&result)
	r := result.Response
	d := responseMeta(resp.StatusCode, "", p.key, p.secret)
	if err == nil && r != nil {
		d = responseMeta(resp.StatusCode, r.RequestID, p.key, p.secret)
		if r.Error != nil {
			d.reason, d.code = dnsPodError(r.Error.Code)
			return 0, d
		}
	}
	switch {
	case resp.StatusCode/100 != 2:
		d.httpFailure()
	case err != nil || r == nil:
		d.reason = "invalid_response"
	case action == tencentcloud.CreateRecord && r.RecordID == 0:
		d.reason = "missing_record_id"
	default:
		d.fields(logger(ctx)).Info("certificate.dns.api_confirmed")
		return r.RecordID, nil
	}
	return 0, d
}

// Only recognized protocol constants can be forwarded to administrators.
// Unknown subcodes degrade to a fixed family, never a raw upstream string.
// https://cloud.tencent.com/document/product/1427/56180
func dnsPodError(code string) (string, string) {
	switch code {
	case "AuthFailure.SecretIdNotFound", "AuthFailure.SignatureFailure", "AuthFailure.SignatureExpire",
		"AuthFailure.TokenFailure", "AuthFailure.InvalidSecretId", "AuthFailure.SecretIdNotExist", "FailedOperation.LoginFailed":
		return "authentication", code
	case "UnauthorizedOperation", "AuthFailure.UnauthorizedOperation", "AuthFailure.CamSignatureVerification",
		"OperationDenied.NoPermissionToOperateDomain", "OperationDenied.DomainOwnerAllowedOnly", "OperationDenied.NotAdmin",
		"FailedOperation.LoginAreaNotAllowed", "OperationDenied.IPInBlacklistNotAllowed", "InvalidParameter.RequestIpLimited":
		return "permission_denied", code
	case "InvalidParameterValue.DomainNotExists", "InvalidParameter.DomainInvalid", "InvalidParameter.DomainIdInvalid",
		"InvalidParameter.DomainIsAliaser", "ResourceNotFound.DomainNotExists", "FailedOperation.DomainIsLocked",
		"InvalidParameter.DomainNotAllowedModifyRecords":
		return "zone_unavailable", code
	case "InvalidParameter.DomainRecordExist", "InvalidParameter.RecordAlreadyExists":
		return "record_conflict", code
	case "InvalidParameter.RecordLineInvalid", "InvalidParameter.SubdomainInvalid", "InvalidParameter.RecordValueInvalid",
		"InvalidParameter.RecordTypeInvalid", "FailedOperation.MustAddDefaultLineFirst":
		return "invalid_record", code
	case "LimitExceeded.RecordTtlLimit", "LimitExceeded.SubdomainLevelLimit", "LimitExceeded.SubdomainRollLimit":
		return "record_limit", code
	case "RequestLimitExceeded", "RequestLimitExceeded.RequestLimitExceeded":
		return "rate_limit", code
	}
	family, _, _ := strings.Cut(code, ".")
	switch family {
	case "AuthFailure", "UnauthorizedOperation", "OperationDenied", "InternalError", "InvalidParameter", "InvalidParameterValue",
		"FailedOperation", "ResourceNotFound", "ResourceUnavailable", "MissingParameter", "LimitExceeded", "UnsupportedOperation", "RequestLimitExceeded":
		return "provider_rejected", family
	}
	return "provider_rejected", ""
}
