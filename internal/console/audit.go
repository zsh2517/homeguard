package console

import (
	"database/sql"
	_ "embed"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"homelab-gateway/internal/audit"
	"homelab-gateway/internal/logquery"
	"homelab-gateway/internal/store"
)

var auditZone = time.FixedZone("UTC+8", 8*60*60)

//go:embed static/audit.js
var auditScript []byte

type auditOption struct{ Value, Label string }

var auditKinds = []auditOption{{"account_login", "账户登录"}, {"oidc_login", "站点 OIDC 登录"}, {"external_authorization", "外部应用授权"}, {"site_password", "独立密码登录"}, {"site_access", "站点鉴权"}, {"registration", "账户注册"}, {"management", "管理操作"}}
var auditResults = []auditOption{{"success", "成功"}, {"failure", "失败"}}
var auditMethods = []auditOption{{"account", "账户密码"}, {"passkey", "Passkey"}, {"external_oidc", "第三方 OIDC 登录网关"}, {"oidc_provider", "网关 OIDC 授权"}, {"password", "独立密码"}, {"session", "站点会话"}, {"public", "公开访问或注册"}, {"invitation", "邀请注册"}, {"console", "管理页面"}, {"api", "管理 API"}, {"cli", "命令行"}}
var auditOperations = []auditOption{
	{"dns_provider.create", "添加 DNS 提供商"}, {"dns_provider.update", "修改 DNS 提供商"}, {"dns_provider.delete", "删除 DNS 提供商"},
	{"dns_zone.create", "添加托管域名"}, {"dns_zone.update", "修改托管域名"}, {"dns_zone.delete", "删除托管域名"},
	{"certificate.create", "申请证书"}, {"certificate.retry", "重试申请或续期证书"}, {"certificate.delete", "删除证书"},
	{"certificate.nodes", "修改泛解析证书授权"}, {"site.https", "修改站点 HTTPS 或快捷申请证书"},
	{"pki.create", "新建或导入证书"}, {"pki.default", "设置默认 CA"}, {"pki.delete", "删除证书"}, {"pki.append", "补充证书链"},
	{"node.create", "添加网关节点"}, {"node.rename", "更改网关节点名称"}, {"node.delete", "删除网关节点"},
	{"node.rotate", "轮换网关节点 Token"}, {"node.reveal", "查看网关节点 Token"}, {"node.copy", "复制网关节点 Token"},
	{"node.upgrade", "请求更新网关节点"},
	{"node.restart", "请求重启网关节点"}, {"node.restart_control", "重启控制面"},
	{"node.upgrade_control", "请求更新并重启控制面"},
	{"node.install", "导出节点安装脚本"},
	{"node.export_proxy", "导出前置网关配置"},
	{"node.fallback", "修改节点回退设置"},
	{"node.l4", "修改四层监听与分流"}, {"l4.features", "修改首包特征"},
	{"external_app.create", "创建外部应用"}, {"external_app.update", "修改外部应用或授权"}, {"external_app.rotate", "轮换外部应用密钥"}, {"external_app.delete", "删除外部应用"},
	{"system.registration", "修改注册策略"}, {"invitation.create", "创建邀请码"}, {"invitation.expiry", "修改邀请到期时间"}, {"invitation.disable", "停用邀请码"},
	{"system.sessions", "修改登录有效期"}, {"invitation.reveal", "查看邀请码"}, {"invitation.copy", "复制邀请码"}, {"invitation.copy_link", "复制邀请链接"},
	{"system.filing", "修改备案信息"}, {"system.proxy", "修改前置代理"}, {"system.captcha", "修改验证码设置"}, {"system.mail", "修改邮件服务"}, {"system.mail_test", "发送测试邮件"},
	{"system.misc", "修改杂项设置"},
	{"site_group.create", "创建网站组"}, {"site_group.update", "修改网站组"}, {"site_group.delete", "删除网站组"},
	{"user_group.create", "创建用户组"}, {"user_group.update", "修改用户组"}, {"user_group.delete", "删除用户组"},
	{"site_group_password.create", "添加网站组密码"}, {"site_group_password.update", "修改网站组密码"},
	{"site_group_password.reveal", "查看网站组密码"}, {"site_group_password.copy", "请求复制网站组密码"},
	{"user.bootstrap", "初始化管理员"}, {"user.create", "创建用户"}, {"user.update", "修改用户"}, {"user.delete", "删除用户"},
	{"user.profile", "修改个人资料"}, {"user.nickname", "修改账户昵称"}, {"user.emails", "修改账户邮箱"}, {"user.external_login", "设置外部登录方式"}, {"passkey.create", "添加 Passkey"}, {"passkey.delete", "移除 Passkey"},
	{"site.create", "创建站点"}, {"site.update", "修改站点或授权"}, {"site.delete", "删除站点"},
	{"site.identity_key.reveal", "查看上游身份传递密钥"}, {"site.identity_key.copy", "请求复制上游身份传递密钥"},
	{"password.create", "添加独立密码"}, {"password.update", "修改独立密码设置"},
	{"password.reveal", "查看站点密码"}, {"password.copy", "请求复制站点密码"},
	{"audit.reveal", "从审计查看密码"}, {"audit.copy", "从审计请求复制密码"},
}

func auditLabel(options []auditOption, value string) string {
	for _, opt := range options {
		if opt.Value == value {
			return opt.Label
		}
	}
	return value
}

func auditFilters(q url.Values) (audit.Filter, error) {
	f := audit.Filter{Kind: q.Get("kind"), Method: q.Get("method"), Result: q.Get("result"), Site: strings.ToLower(strings.TrimSpace(q.Get("site"))),
		SessionRef: strings.TrimSpace(q.Get("session")), PageSize: logquery.DefaultPageSize, PathMode: q.Get("path_mode"),
		Username: strings.TrimSpace(q.Get("username")), Reason: strings.TrimSpace(q.Get("reason")), IP: strings.TrimSpace(q.Get("ip")), Page: 1,
		RequestMethod: strings.TrimSpace(q.Get("request_method")), RequestPath: q.Get("path"), RequestQuery: q.Get("query"),
		Operation: q.Get("operation"), Target: strings.TrimSpace(q.Get("target")), App: strings.TrimSpace(q.Get("app"))}
	var err error
	f.Selection, err = logSelection(q)
	if err != nil {
		return f, err
	}
	if err := parseLogPage(q, &f); err != nil {
		return f, err
	}
	if err := logquery.ValidatePath(f.PathMode, f.RequestPath); err != nil {
		return f, err
	}
	if f.IP != "" {
		if addr, err := netip.ParseAddr(f.IP); err != nil || addr.Zone() != "" {
			if _, err := netip.ParsePrefix(f.IP); err != nil {
				return f, errors.New("请输入有效的 IP 或网段")
			}
		}
	}
	for _, field := range []struct {
		name   string
		target *time.Time
	}{{"from", &f.From}, {"until", &f.Until}} {
		if raw := q.Get(field.name); raw != "" {
			t, err := time.ParseInLocation("2006-01-02T15:04", raw, auditZone)
			if err != nil {
				return f, errors.New("时间格式无效")
			}
			*field.target = t
		}
	}
	if !f.Until.IsZero() {
		f.Until = f.Until.Add(time.Minute)
		if !f.From.Before(f.Until) {
			return f, errors.New("开始时间不能晚于结束时间")
		}
	}
	return f, nil
}

func (c console) registerAudit(mux *http.ServeMux) {
	mux.HandleFunc("GET /assets/audit.js", func(w http.ResponseWriter, r *http.Request) { serveScript(w, r, auditScript) })
	mux.HandleFunc("GET /audit", c.authorized(true, c.auditPage))
	mux.HandleFunc("GET /audit/count", c.authorized(true, c.logCount))
	mux.HandleFunc("POST /audit", c.managed("audit.reveal", c.auditPage))
}

type auditEntry struct {
	audit.Row
	When, Secret, Explanation string
	Masked                    bool
}

var auditExplanations = map[string]string{
	"invalid_credentials": "用户名或密码错误", "invalid_password": "独立密码错误",
	"password_expired": "独立密码已过期", "password_disabled": "独立密码已停用",
	"session_expired": "站点会话已过期", "account_session_expired": "账户会话已过期",
	"access_denied": "站点拒绝访问", "app_access_denied": "未获应用授权",
	"consent_denied": "用户拒绝授权", "method_disabled": "登录方式已关闭",
	"captcha_required": "需要人机验证", "captcha_unavailable": "人机验证暂不可用",
	"login_required": "需要登录", "authentication_required": "需要身份验证",
	"path_allowlist": "命中路径白名单",
	"admin_required": "需要管理员权限", "unavailable": "服务暂不可用",
}

func advancedFilterCount(f audit.Filter) int {
	n := 0
	for _, field := range []string{f.Method, f.Operation, f.Target, f.App, f.Reason, f.RequestMethod, f.RequestQuery, f.SessionRef} {
		if field != "" {
			n++
		}
	}
	return n
}

func (c console) auditPage(w http.ResponseWriter, r *http.Request, u store.User) {
	q := r.URL.Query()
	f, err := auditFilters(q)
	data := map[string]any{"user": u, "section": "audit", "title": "审计", "filter": f,
		"advanced_count": advancedFilterCount(f),
		"path":           f.RequestPath, "reasons": auditExplanations,
		"from": q.Get("from"), "until": q.Get("until"), "kinds": auditKinds, "methods": auditMethods, "results": auditResults, "operations": auditOperations}
	if optionErr := c.logOptions(r.Context(), q, data, false); optionErr != nil {
		dbFailure(w, optionErr)
		return
	}
	if err != nil {
		data["error"] = err.Error()
		c.render(w, r, 400, "audit.html", data)
		return
	}
	if !q.Has("through") {
		f.ThroughID, err = audit.LatestID(r.Context(), c.store.DB)
		if err != nil {
			dbFailure(w, err)
			return
		}
		q.Set("through", strconv.FormatInt(f.ThroughID, 10))
	}
	// Keep row actions and pagination on the same audit window. A new filter
	// submission starts at the newest entry, including recent management events.
	data["action"] = "/audit?" + q.Encode()
	rows, more, err := audit.List(r.Context(), c.store.DB, f)
	if logQueryError(err) {
		data["error"] = err.Error()
		c.render(w, r, http.StatusBadRequest, "audit.html", data)
		return
	}
	if err != nil {
		dbFailure(w, err)
		return
	}
	var selected int64
	var secret string
	if r.Method == http.MethodPost {
		selected, err = strconv.ParseInt(r.PostForm.Get("audit_id"), 10, 64)
		if err != nil || selected < 1 {
			audit.ManagementFailed(r, "not_revealable")
			http.Error(w, "无效的审计记录", 400)
			return
		}
		err = sql.ErrNoRows
		if slices.ContainsFunc(rows, func(row audit.Row) bool { return row.ID == selected && row.CanReveal }) {
			var siteID, passwordID int64
			siteID, passwordID, err = audit.RevealIDs(r.Context(), c.store.DB, selected)
			if err == nil {
				secret, err = c.store.RevealHistoricalSitePassword(r.Context(), siteID, passwordID)
				if err == nil {
					audit.ManagementTarget(r, passwordID, siteID, "")
				}
			}
		}
		if errors.Is(err, sql.ErrNoRows) {
			audit.ManagementFailed(r, "not_revealable")
			data["error"] = "该记录无可查看的站点密码。"
			if r.Header.Get("Accept") == "text/plain" {
				http.Error(w, "该记录无可查看的站点密码。", http.StatusNotFound)
				return
			}
		} else if err != nil {
			dbFailure(w, err)
			return
		} else if r.Header.Get("Accept") == "text/plain" {
			plaintextPassword(w, secret)
			return
		}
	}
	entries := make([]auditEntry, 0, len(rows))
	for _, row := range rows {
		masked := row.Result == "failure" && row.Reason != "captcha_required" && row.Reason != "captcha_unavailable" && ((row.Kind == "account_login" && row.Method == "account") || row.Kind == "site_password")
		row.Kind = auditLabel(auditKinds, row.Kind)
		row.Operation = auditLabel(auditOperations, row.Operation)
		row.Result = auditLabel(auditResults, row.Result)
		row.Method = auditLabel(auditMethods, row.Method)
		entry := auditEntry{Row: row, Masked: masked, When: row.Time.In(auditZone).Format("2006-01-02 15:04:05"), Explanation: auditExplanations[row.Reason]}
		if row.ID == selected {
			entry.Secret = secret
		}
		entries = append(entries, entry)
	}
	data["entries"] = entries
	var newest, oldest int64
	if len(rows) > 0 {
		newest, oldest = rows[0].ID, rows[len(rows)-1].ID
	}
	logPages(data, "/audit", q, f.Page, len(rows), newest, oldest, more)
	c.render(w, r, 200, "audit.html", data)
}
