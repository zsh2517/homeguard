package store

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

type CachePolicy struct {
	Mode  string      `json:"mode"`
	Rules []CacheRule `json:"rules,omitempty"`
}

type CacheRule struct {
	Pattern        string `json:"pattern"`
	Mode           string `json:"mode"`
	MaxAge         int    `json:"max_age,omitempty"`
	MustRevalidate bool   `json:"must_revalidate,omitempty"`
	compiled       *regexp.Regexp
}

const (
	MaxCacheRules = 64
	MaxCacheAge   = 365 * 24 * 60 * 60
)

// PrepareCachePolicy validates the entire list before installing it. A missing
// policy on an update means that an older client did not submit the field.
func (s *Site) PrepareCachePolicy() error {
	if s.CachePolicy == nil {
		return nil
	}
	p := *s.CachePolicy
	if s.IsControl && (p.Mode != "no_store" || len(p.Rules) > 0) {
		return errors.New("控制面不能设置缓存策略")
	}
	switch p.Mode {
	case "no_store", "follow", "media", "static":
	default:
		return errors.New("缓存策略无效")
	}
	if len(p.Rules) > MaxCacheRules {
		return fmt.Errorf("缓存规则最多允许 %d 条", MaxCacheRules)
	}
	p.Rules = slices.Clone(p.Rules)
	for i := range p.Rules {
		r := &p.Rules[i]
		if strings.TrimSpace(r.Pattern) == "" || !utf8.ValidString(r.Pattern) || strings.ContainsAny(r.Pattern, "\x00\r\n") {
			return fmt.Errorf("缓存规则第 %d 条的正则表达式无效", i+1)
		}
		if len(r.Pattern) > 1024 {
			return fmt.Errorf("缓存规则第 %d 条的正则表达式超过 1024 字节", i+1)
		}
		switch r.Mode {
		case "no_store", "force", "follow":
			if r.MaxAge != 0 || r.MustRevalidate {
				return fmt.Errorf("缓存规则第 %d 条只有覆盖策略可以设置有效期或要求重新验证", i+1)
			}
		case "custom":
			if r.MaxAge < 0 || r.MaxAge > MaxCacheAge {
				return fmt.Errorf("缓存规则第 %d 条的有效期必须在 0 到 %d 秒之间", i+1, MaxCacheAge)
			}
		default:
			return fmt.Errorf("缓存规则第 %d 条的策略无效", i+1)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return fmt.Errorf("缓存规则第 %d 条的正则表达式无效", i+1)
		}
		r.compiled = re
	}
	s.CachePolicy = &p
	return nil
}

// CacheRuleFor matches the original, decoded request path before the upstream
// base path is added. Cache decisions never take part in admission.
func (s Site) CacheRuleFor(u *url.URL) CacheRule {
	deny := CacheRule{Mode: "no_store"}
	p := s.CachePolicy
	if s.IsControl || p == nil || u == nil {
		return deny
	}
	if len(p.Rules) == 0 && p.Mode == "follow" {
		return CacheRule{Mode: "follow"}
	}
	if !unambiguousPath(u) {
		return deny
	}
	// A site read outside the node snapshot may not yet be compiled.
	if len(p.Rules) > 0 && p.Rules[0].compiled == nil {
		if s.PrepareCachePolicy() != nil {
			return deny
		}
		p = s.CachePolicy
	}
	for _, rule := range p.Rules {
		if rule.compiled == nil || rule.compiled.String() != rule.Pattern {
			return deny
		}
		if rule.compiled.MatchString(u.Path) {
			return rule
		}
	}
	return CacheRule{Mode: p.Mode}
}
