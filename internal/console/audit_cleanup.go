package console

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"homelab-gateway/internal/store"
)

// Only the resulting text is sent to the administrator. The generator doesn't use a DB handle.
type cleanupForm struct {
	Retention, Days, Scope, Result, SiteMode, SiteID, Domain string
}

func cleanupValues(q url.Values) cleanupForm {
	f := cleanupForm{
		Retention: q.Get("retention"), Days: q.Get("days"), Scope: q.Get("scope"), Result: q.Get("result"),
		SiteMode: q.Get("site_mode"), SiteID: q.Get("site_id"), Domain: q.Get("domain"),
	}
	if f.Retention == "" {
		f.Retention = "90"
	}
	if f.Scope == "" {
		f.Scope = "access"
	}
	if f.Result == "" {
		f.Result = "any"
	}
	if f.SiteMode == "" {
		f.SiteMode = "all"
	}
	return f
}

var cleanupHostLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func historicalDomain(value string) (string, bool) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		return host, true
	}
	if len(host) > 253 {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if !cleanupHostLabel.MatchString(label) {
			return "", false
		}
	}
	return host, true
}

func cleanupSQL(f cleanupForm) (preview, deletion string, err error) {
	return logCleanupSQL(f, false)
}

func logCleanupSQL(f cleanupForm, requests bool) (preview, deletion string, err error) {
	daysText := f.Retention
	switch f.Retention {
	case "7", "30", "90", "180", "365":
		if f.Days != "" {
			return "", "", errors.New("已填写自定义天数，请选择自定义保留时长或清空天数。")
		}
	case "custom":
		daysText = f.Days
	default:
		return "", "", errors.New("请选择保留时长。")
	}
	days, err := strconv.ParseInt(daysText, 10, 32)
	if err != nil || days < 1 {
		return "", "", errors.New("保留天数须为正整数。")
	}
	// Very long intervals can underflow a timestamp. An age comparison also
	// supports those intervals, while ordinary retention uses the time index.
	age := fmt.Sprintf("occurred_at < CURRENT_TIMESTAMP - make_interval(days => %d)", days)
	if days > 1000000 {
		age = fmt.Sprintf("CURRENT_TIMESTAMP - occurred_at > make_interval(days => %d)", days)
	}
	conditions := []string{age}
	table := "public.audit_events"
	if requests {
		table = "public.access_logs"
		switch f.Scope {
		case "all":
		case "basic":
			conditions = append(conditions, "details IS NULL")
		case "detailed":
			conditions = append(conditions, "details IS NOT NULL")
		default:
			return "", "", errors.New("不支持该记录范围。")
		}
		switch f.Result {
		case "any":
		case "1xx", "2xx", "3xx", "4xx", "5xx":
			conditions = append(conditions, "status_code / 100 = "+f.Result[:1])
		default:
			return "", "", errors.New("不支持该 HTTP 状态。")
		}
	} else {
		switch f.Scope {
		case "all":
		case "access", "access_path":
			conditions = append(conditions, "kind = 'site_access'")
			if f.Scope == "access_path" {
				conditions = append(conditions, "request_path <> ''")
			}
		case "login":
			conditions = append(conditions, "kind IN ('account_login', 'oidc_login', 'site_password', 'external_authorization')")
		case "account_login", "oidc_login", "site_password", "registration", "management", "external_authorization":
			conditions = append(conditions, "kind = '"+f.Scope+"'")
		default:
			return "", "", errors.New("不支持该记录范围。")
		}
		switch f.Result {
		case "any":
		case "success", "failure":
			conditions = append(conditions, "result = '"+f.Result+"'")
		default:
			return "", "", errors.New("不支持该事件结果。")
		}
	}
	if (f.SiteID != "" && f.SiteMode != "id") || (f.Domain != "" && f.SiteMode != "domain") {
		return "", "", errors.New("已填写的站点 ID 或域名与站点范围不符。")
	}
	switch f.SiteMode {
	case "all":
	case "id":
		id, err := strconv.ParseInt(f.SiteID, 10, 64)
		if err != nil || id < 1 {
			return "", "", errors.New("站点 ID 须为正整数。")
		}
		conditions = append(conditions, fmt.Sprintf("site_id = %d", id))
	case "domain":
		host, ok := historicalDomain(f.Domain)
		if !ok {
			return "", "", errors.New("请填写历史入口的主机名或 IP 地址，省略协议、端口及路径。")
		}
		conditions = append(conditions, "site_domain = '"+host+"'")
	default:
		return "", "", errors.New("不支持该站点匹配方式。")
	}
	where := "\nWHERE " + strings.Join(conditions, "\n  AND ") + ";"
	preview = "BEGIN ISOLATION LEVEL REPEATABLE READ;\nSET LOCAL TIME ZONE 'UTC';\nSELECT COUNT(*) AS matching_rows\nFROM " + table + where
	deletion = "DELETE FROM " + table + where
	return preview, deletion, nil
}

func (c console) auditCleanup(w http.ResponseWriter, r *http.Request, user store.User) {
	c.logCleanup(w, r, user, false)
}

func (c console) accessLogCleanup(w http.ResponseWriter, r *http.Request, user store.User) {
	c.logCleanup(w, r, user, true)
}

func (c console) logCleanup(w http.ResponseWriter, r *http.Request, user store.User, requests bool) {
	f := cleanupValues(r.URL.Query())
	section, title := "audit", "手动清理指引"
	if requests {
		section, title = "access-logs", "访问日志清理指引"
		if r.URL.Query().Get("scope") == "" {
			f.Scope = "all"
		}
	}
	data := map[string]any{"user": user, "section": section, "title": title, "form": f, "request_logs": requests}
	status := http.StatusOK
	if r.URL.Query().Has("generate") {
		preview, deletion, err := logCleanupSQL(f, requests)
		if err != nil {
			status = http.StatusBadRequest
			data["error"] = err.Error()
		} else {
			data["preview"] = preview
			data["deletion"] = deletion
		}
	}
	c.render(w, r, status, "audit-cleanup.html", data)
}
