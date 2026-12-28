package store

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Compiled once per site on snapshot installation and shared by all aliases.
type pathAllowlist struct {
	source string
	rules  []*regexp.Regexp
}

func NormalizePathAllowlist(raw string) (string, error) {
	p, err := compilePathAllowlist(raw)
	if p == nil {
		return "", err
	}
	return p.source, nil
}

func compilePathAllowlist(raw string) (*pathAllowlist, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 64<<10 {
		return nil, errors.New("路径白名单不能超过 64 KiB")
	}
	raw = strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	var p pathAllowlist
	var lines []string
	for i, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(lines) >= 128 {
			return nil, errors.New("路径白名单最多允许 128 条规则")
		}
		if len(line) > 1024 {
			return nil, fmt.Errorf("路径白名单第 %d 行超过 1024 字节", i+1)
		}
		re, err := regexp.Compile(line)
		if err != nil || strings.ContainsRune(line, 0) {
			return nil, fmt.Errorf("路径白名单第 %d 行的正则表达式无效", i+1)
		}
		lines = append(lines, line)
		p.rules = append(p.rules, re)
	}
	if len(lines) == 0 {
		return nil, nil
	}
	p.source = strings.Join(lines, "\n")
	return &p, nil
}

func (s *Site) PreparePathAllowlist() error {
	p, err := compilePathAllowlist(s.PathAllowlist)
	if err != nil {
		return err
	}
	if s.IsControl && p != nil {
		return errors.New("控制面不能设置路径白名单")
	}
	s.compiledPaths = p
	if p != nil {
		s.PathAllowlist = p.source
	} else {
		s.PathAllowlist = ""
	}
	return nil
}

// AllowsPath only decides whether a normal site request can use public
// admission. The caller handles disabled sites and gateway endpoints first.
func (s Site) AllowsPath(u *url.URL) bool {
	if s.IsControl || s.PathAllowlist == "" || !unambiguousPath(u) {
		return false
	}
	p := s.compiledPaths
	if p == nil || p.source != s.PathAllowlist {
		// A site loaded directly from the store may not be a node snapshot.
		// Never accept a partial list or reuse a previous revision's rules.
		if err := s.PreparePathAllowlist(); err != nil || s.compiledPaths == nil {
			return false
		}
		p = s.compiledPaths
	}
	for _, re := range p.rules {
		if re.MatchString(u.Path) {
			return true
		}
	}
	return false
}

// Match the decoded path only. Leave requests whose path could be interpreted
// differently after proxying or another decoding pass under normal auth.
func unambiguousPath(u *url.URL) bool {
	if u == nil || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") || !utf8.ValidString(u.Path) ||
		strings.Contains(u.Path, "//") || strings.ContainsAny(u.Path, "\\%?#;") ||
		strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return false
	}
	if u.RawPath != "" && strings.Count(u.RawPath, "/") != strings.Count(u.Path, "/") {
		return false
	}
	for part := range strings.SplitSeq(u.Path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}
