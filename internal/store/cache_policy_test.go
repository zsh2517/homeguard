package store

import (
	"net/url"
	"strings"
	"testing"
)

func TestOrderedCacheRules(t *testing.T) {
	site := Site{CachePolicy: &CachePolicy{Mode: "static", Rules: []CacheRule{
		{Pattern: "^/图/私有$", Mode: "no_store"},
		{Pattern: "^/图/", Mode: "custom", MaxAge: 120, MustRevalidate: true},
		{Pattern: "^/other", Mode: "follow"},
		{Pattern: "^/blob", Mode: "force"},
	}}}
	if err := site.PrepareCachePolicy(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		raw, mode string
		age       int
	}{
		{"/%E5%9B%BE/私有?name=/other", "no_store", 0},
		{"/图/2?name=1", "custom", 120},
		{"/other", "follow", 0},
		{"/blob", "force", 0},
		{"/unchanged?x=/other", "static", 0},
		{"/other%2F1", "no_store", 0},
		{"/blob/../x", "no_store", 0},
		{"/blob//2", "no_store", 0},
	} {
		u, err := url.ParseRequestURI(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		r := site.CacheRuleFor(u)
		if r.Mode != tc.mode || r.MaxAge != tc.age || r.MustRevalidate != (tc.mode == "custom") {
			t.Errorf("path %s: %+v", tc.raw, r)
		}
	}
}

func TestCachePolicyValidation(t *testing.T) {
	p := &url.URL{Path: "/any"}
	if (Site{}).CacheRuleFor(p).Mode != "no_store" {
		t.Fatal("missing cache policy should not cache")
	}
	for _, s := range []Site{
		{CachePolicy: &CachePolicy{Mode: "force"}},
		{CachePolicy: &CachePolicy{Mode: "static", Rules: make([]CacheRule, MaxCacheRules+1)}},
		{IsControl: true, CachePolicy: &CachePolicy{Mode: "follow"}},
	} {
		if s.PrepareCachePolicy() == nil {
			t.Error("invalid site policy accepted")
		}
	}
	for _, bad := range []CacheRule{
		{Pattern: "", Mode: "force"},
		{Pattern: "[", Mode: "force"},
		{Pattern: "\x00", Mode: "force"},
		{Pattern: "/one\n/two", Mode: "force"},
		{Pattern: strings.Repeat("a", 1025), Mode: "force"},
		{Pattern: "^/", Mode: "static"},
		{Pattern: "^/", Mode: "custom", MaxAge: -1},
		{Pattern: "^/", Mode: "custom", MaxAge: MaxCacheAge + 1},
		{Pattern: "^/", Mode: "follow", MaxAge: 60},
	} {
		s := Site{CachePolicy: &CachePolicy{Mode: "follow", Rules: []CacheRule{{Pattern: "^/", Mode: "force"}, bad}}}
		if err := s.PrepareCachePolicy(); err == nil || !strings.Contains(err.Error(), "第 2 条") {
			t.Errorf("bad rule %+v: %v", bad, err)
		}
		if s.CacheRuleFor(p).Mode != "no_store" {
			t.Fatal("partially compiled rules were applied")
		}
	}
}
