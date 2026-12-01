package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"homelab-gateway/internal/audit"
)

const ICPPortal = "https://beian.miit.gov.cn/"

var policeFilingPattern = regexp.MustCompile(`^(?:[\p{Han} ]+)?([0-9]{14})\s*号?$`)

type FilingLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

type Filing struct {
	ICP, Police string
	Other       []FilingLink
}

func (f Filing) PoliceURL() string {
	match := policeFilingPattern.FindStringSubmatch(f.Police)
	if match == nil {
		return ""
	}
	return "https://beian.mps.gov.cn/#/query/webSearch?code=" + match[1]
}

func (f Filing) Validate() error {
	validLabel := func(label string) bool { return len(label) <= 240 && strings.IndexFunc(label, unicode.IsControl) < 0 }
	if !validLabel(f.ICP) || !validLabel(f.Police) || (f.Police != "" && f.PoliceURL() == "") {
		return errors.New("请核对备案号，公安备案号应包含 14 位数字。")
	}
	for _, item := range f.Other {
		u, err := url.ParseRequestURI(item.URL)
		if item.Label == "" || !validLabel(item.Label) || err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || strings.Contains(item.URL, "\\") {
			return errors.New("其他备案须填写名称和完整的 HTTP 或 HTTPS 查询链接。")
		}
	}
	return nil
}

func (s *Store) Filing(ctx context.Context) (Filing, error) {
	var f Filing
	var raw []byte
	err := s.DB.QueryRowContext(ctx, "SELECT icp,police,other_links FROM system_filing WHERE singleton").Scan(&f.ICP, &f.Police, &raw)
	if err == nil {
		err = json.Unmarshal(raw, &f.Other)
	}
	return f, err
}

func (s *Store) SaveFiling(ctx context.Context, f Filing) error {
	if err := f.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(f.Other)
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "UPDATE system_filing SET icp=$1,police=$2,other_links=$3 WHERE singleton", f.ICP, f.Police, raw); err != nil {
		return err
	}
	return audit.CommitManagement(ctx, tx, 0, 0, "备案号")
}
