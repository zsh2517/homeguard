package console

import (
	"fmt"
	"strings"

	"homelab-gateway/internal/store"
)

// Keep the API's validation messages stable and point console users to the
// relevant input. A blank field means the message applies to the whole form.
func siteValidationError(err error) (message, field string) {
	if alias, ok := err.(*store.AliasError); ok {
		message, _ := siteValidationError(alias.Err)
		return fmt.Sprintf("第 %d 个附加入口有误。%s", alias.Position, message), "aliases"
	}
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "site name must"):
		return "请填写站点名称，最多 160 字节。", "name"
	case strings.HasPrefix(msg, "site address must"):
		return "入口只接受 HTTP 或 HTTPS 地址，例如 https://nas.example.net。请移除路径、查询参数和片段。", "public_url"
	case strings.HasPrefix(msg, "control plane domain"):
		return "此域名已为控制面保留。请在站点列表顶部的「HomeGuard 控制面」中配置入口。", "public_url"
	case strings.HasPrefix(msg, "duplicate site hostname"):
		return "入口域名重复，请检查主入口和附加入口。", "aliases"
	case strings.HasPrefix(msg, "upstream_url"):
		return "请填写 HTTP 或 HTTPS 上游地址，可包含路径，不能包含查询参数或片段。", "upstream_url"
	case strings.HasPrefix(msg, "certificate verification"):
		return "只有 HTTPS 上游才能跳过证书校验。", "insecure_skip_verify"
	case strings.HasPrefix(msg, "upstream_host_mode"):
		return "请选择有效的回源 Host 模式。", "upstream_host_mode"
	case strings.HasPrefix(msg, "upstream_host"):
		return "请填写域名或 IP 地址，可带端口，例如 app.internal:8443。", "upstream_host"
	case strings.Contains(msg, "access_log_mode"):
		return "请选择有效的访问记录模式。", "access_log_mode"
	case strings.Contains(msg, "request_log_mode"):
		return "请选择有效的访问日志模式。", "request_log_mode"
	case strings.Contains(msg, "路径白名单"):
		return msg, "path_allowlist"
	case strings.Contains(msg, "缓存"):
		var n int
		if _, err := fmt.Sscanf(msg, "缓存规则第 %d 条", &n); err == nil {
			if strings.Contains(msg, "有效期") {
				return msg, fmt.Sprintf("cache-age-%d", n)
			}
			return msg, fmt.Sprintf("cache-rule-%d", n)
		}
		return msg, "cache_mode"
	case strings.Contains(msg, "访问方式"):
		return msg, "user_auth"
	default:
		return msg, ""
	}
}
