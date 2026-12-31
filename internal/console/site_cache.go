package console

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"homelab-gateway/internal/store"
)

func readCachePolicyForm(form url.Values, site *store.Site) error {
	if !form.Has("cache_mode") {
		return nil // An older editor must not clear a saved policy.
	}
	patterns, modes, ages := form["cache_rule_pattern"], form["cache_rule_mode"], form["cache_rule_max_age"]
	if len(patterns) != len(modes) || len(patterns) != len(ages) {
		return errors.New("缓存规则字段不完整，请重新加载站点。")
	}
	if len(patterns) > store.MaxCacheRules {
		return fmt.Errorf("缓存规则最多允许 %d 条", store.MaxCacheRules)
	}
	policy := &store.CachePolicy{Mode: form.Get("cache_mode")}
	site.CachePolicy = policy
	// Parse the entire draft even on error, so later rows survive a retry.
	var ageErr error
	for i, pattern := range patterns {
		rule := store.CacheRule{Pattern: pattern, Mode: modes[i]}
		if rule.Mode == "custom" {
			seconds, err := strconv.Atoi(ages[i])
			if err != nil {
				if ageErr == nil {
					ageErr = fmt.Errorf("缓存规则第 %d 条的有效期必须是整数秒。", i+1)
				}
				seconds = -1
			}
			rule.MaxAge = seconds
		}
		policy.Rules = append(policy.Rules, rule)
	}
	// Only checked boxes are submitted. Their one-based positions track the
	// displayed order even after moving or removing a rule.
	for _, value := range form["cache_rule_must_revalidate"] {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > len(policy.Rules) {
			return errors.New("缓存规则序号无效，请重新加载站点。")
		}
		if rule := &policy.Rules[n-1]; rule.Mode == "custom" {
			rule.MustRevalidate = true
		}
	}
	return ageErr
}
