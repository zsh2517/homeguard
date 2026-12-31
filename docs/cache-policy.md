# 站点缓存策略

在「站点管理 → 新建或编辑站点 → 缓存策略」设置。每个普通站点独立配置，主入口和附加入口共用。保存后随站点配置下发到节点。「复制新建」默认不带缓存策略，可勾选复制。

## 基础策略

| 选项 | API 值 | 回源响应的处理 |
| --- | --- | --- |
| 不缓存（默认） | `no_store` | 设置 `Cache-Control: private, no-store` |
| 跟随上游 | `follow` | 保留上游缓存头。上游没有设置时也不补充 |
| 媒体文件强制缓存 | `media` | 图片、视频、字体在浏览器缓存 24 小时，其他不缓存 |
| 静态资源强制缓存 | `static` | 媒体文件加 JavaScript 和 CSS 在浏览器缓存 24 小时，其他不缓存 |

媒体和静态资源优先按上游 `Content-Type` 识别，包括没有文件后缀的预览接口。类型缺失或为 `application/octet-stream` 时按常见扩展名判断，忽略大小写。返回 HTML 或 JSON 的 `.jpg` 地址不会仅凭后缀被强制缓存。音频不在媒体预设内，可以单独配置路径。

无后缀接口返回 `304` 且省略 `Content-Type` 时，媒体和静态资源预设不会用新的缓存头覆盖已存副本的策略。明确指定的路径规则仍然生效。

## 路径规则

按从上到下的顺序取**第一条匹配**的规则，未命中时用本站基础策略。把具体例外放在通用规则前。每站最多 64 条，每条 Go 正则表达式不超过 1024 字节。匹配浏览器请求的解码后路径，不含域名、查询参数或回源基础路径。使用 `^` 和 `$` 限定匹配范围。配置规则后，遇到重复斜杠、点段、编码斜杠等[有歧义的路径](path-allowlist.md)时不缓存。

| 示例正则 | 选项 | API 值 | 用途 |
| --- | --- | --- | --- |
| `^/assets/private/` | 不缓存 | `no_store` | 排除敏感内容 |
| `^/assets/` | 强制缓存 | `force` | 该路径下的资源缓存 24 小时，不限文件类型 |
| `^/api/preview/` | 跟随上游 | `follow` | 沿用已设置好缓存策略和 ETag 的预览接口 |
| `^/api/thumbnail/` | 覆盖缓存策略 | `custom` | 设置浏览器有效期 0 至 31536000 秒，可勾选过期后必须重新验证 |

**需要在每次取用时检查权限的图片**可设置有效期 0 秒并勾选「过期后必须重新验证」。响应将包含 `Cache-Control: private, max-age=0, must-revalidate`。上游须先检查权限，再核对 `If-None-Match` 或 `If-Modified-Since`，内容未变时返回 `304`。HomeGuard 保留条件请求和验证器，不生成 ETag，也不保存业务响应正文。

## 生效范围

- 缓存规则不授予访问权限。网关先执行站点鉴权和路径白名单，再对回源响应应用缓存策略。启用上游身份传递不会再额外添加 `no-store`。登录、拒绝访问等网关自有页面、内置控制面和节点回退继续执行原有逻辑。
- 强制和覆盖缓存仅对 GET、HEAD 的 `200`、`206`、`304` 生效，设置 `private, max-age=N`，其他方法或状态按不缓存处理。除跟随上游外，网关统一替换 `Cache-Control` 并移除上游 `Expires`、`Pragma`。跟随模式会保留上游的共享缓存许可，涉及用户身份的响应应由上游正确设置 `private` 或 `no-store`。
- 强制和覆盖会取代上游的 `no-store`。有效期内浏览器可能不再请求网关，即使切换账号、退出登录或撤权仍可能看到之前的内容。更改站点策略不能立即清除浏览器已保存的副本。

## 管理 API

创建和更新普通站点时，可在站点 JSON 中加入以下字段。更新时省略 `cache_policy` 或传 `null` 保留原值，提交对象时整体替换。清空规则可只提交基础策略，例如 `{"cache_policy":{"mode":"no_store"}}`。

```json
{
  "cache_policy": {
    "mode": "static",
    "rules": [
      {"pattern": "^/assets/private/", "mode": "no_store"},
      {"pattern": "^/assets/", "mode": "force"},
      {"pattern": "^/api/preview/", "mode": "follow"},
      {"pattern": "^/api/thumbnail/", "mode": "custom", "max_age": 0, "must_revalidate": true}
    ]
  }
}
```

## 升级与回退

1. 从 0.11.0 升级前备份数据库、配置和密钥，停止旧控制面。按[部署指南](deployment.md)加载迁移环境，用新版程序执行 `homeguard migrate status`、`homeguard migrate up`、`homeguard migrate status`，确认由 `version=37 dirty=false` 升至 `version=38 dirty=false` 后启动控制面。
2. 升级承载站点的所有网关节点后再配置规则。旧节点仍按旧逻辑处理缓存。所有已有普通站点和新站点默认不缓存，包括先前透传缓存头的公开站点。需要恢复透传时请为相应站点选择「跟随上游」。
3. 回退到 0.11.0 会丢弃站点缓存配置。先备份并停服，在版本 38 用 0.12.0 程序执行 `homeguard migrate down 1`，确认 `version=37 dirty=false` 后切回旧程序及对应节点。
