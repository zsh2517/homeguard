package certissuer

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/libdns/libdns"
)

// Dynadot REST v2 supports append and value-specific delete. Do not fall
// back to the legacy set_dns operation that replaces an entire zone.
// https://www.dynadot.com/domain/api-document
type dynadot struct {
	key, secret string
}

func (p *dynadot) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return p.change(ctx, http.MethodPost, zone, records)
}
func (p *dynadot) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return p.change(ctx, http.MethodDelete, zone, records)
}

type subRecord struct {
	Host  string `json:"sub_host"`
	Type  string `json:"record_type"`
	Value string `json:"record_value1"`
}

type dynadotChange struct {
	Records []subRecord `json:"dns_sub_list"`
	Append  bool        `json:"add_dns_to_current_setting,omitempty"`
}

func (p *dynadot) change(ctx context.Context, method, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil
	}
	change := dynadotChange{Append: method == http.MethodPost}
	for _, record := range records {
		rr := record.RR()
		if rr.Type != "TXT" || rr.Data == "" || (rr.Name != "_acme-challenge" && !strings.HasPrefix(rr.Name, "_acme-challenge.")) {
			return nil, errors.New("Dynadot only supports ACME TXT changes")
		}
		change.Records = append(change.Records, subRecord{rr.Name, "txt", rr.Data})
	}
	body, err := json.Marshal(change)
	if err != nil {
		return nil, err
	}
	path := "/restful/v2/domains/" + strings.TrimSuffix(zone, ".") + "/records"
	req, err := http.NewRequestWithContext(ctx, method, "https://api.dynadot.com"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	// The optional X-Request-ID is empty; its line remains part of the signature.
	mac := hmac.New(sha256.New, []byte(p.secret))
	io.WriteString(mac, p.key+"\n"+path+"\n\n")
	mac.Write(body)
	req.Header.Set("Authorization", "Bearer "+p.key)
	req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := providerClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var answer struct {
		Code *int `json:"code"`
	}
	d := responseMeta(resp.StatusCode, resp.Header.Get("X-Request-ID"), p.key, p.secret)
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&answer)
	if err == nil && answer.Code != nil && *answer.Code != 200 && *answer.Code != 0 && *answer.Code >= -999999 && *answer.Code <= 999999 {
		d.code = strconv.Itoa(*answer.Code)
	}
	if resp.StatusCode/100 != 2 || err != nil || answer.Code == nil || (*answer.Code != 200 && *answer.Code != 0) {
		d.httpFailure()
		if resp.StatusCode/100 == 2 && (err != nil || answer.Code == nil) {
			d.reason = "invalid_response"
		}
		return nil, d
	}
	d.fields(logger(ctx)).Info("certificate.dns.api_confirmed")
	return records, nil
}
