# homelab-gateway

同一个 Go 可执行文件可以运行控制面、网关，或同时运行两者。控制面提供管理页面、账户 API、OIDC 登录和节点 gRPC 接口，数据保存在 PostgreSQL。网关主动连接控制面，按本节点获分配的站点检查请求并回源。管理页面使用 Gonja 和嵌入的 Tailwind CSS。

正式部署所需的服务器地址、PostgreSQL 账号和授权、表结构导入、备份恢复及 systemd 配置，见 [HomeGuard 正式部署指南](docs/deployment.md)。

## 启动开发环境

使用 Go 1.27.4。Go 模块和服务入口位于仓库根目录。以下 PowerShell 命令从仓库根目录执行。

1. 在 ainode1 配置 PostgreSQL 并建立隧道。已有配置时可跳过 `-Setup`，已有隧道时可直接进入下一步。

   ```powershell
   $keys = 'C:/workSpace/gpu-workspace/aivideo-platform/credentials/ssh'
   $sshConfig = @{
       IdentityFile = "$keys/id_ed25519_gpu1"
       KnownHostsFile = "$keys/known_hosts"
   }
   .\scripts\dev-db.ps1 @sshConfig -Setup
   .\scripts\dev-db.ps1 @sshConfig
   ```

   隧道默认监听 `127.0.0.1:15447`，自动发现远端容器的回环端口。开发脚本默认使用库 `homelab_gateway_dev`、容器 `homelab-gateway-dev-db` 和持久卷 `homelab-gateway-dev-pgdata`。首次准备环境时可用 `-DatabaseName`、`-AdminRole`、`-MigrationRole`、`-RuntimeRole` 指定实际名称。远端凭据在 `~/.config/homelab-gateway/`，本机连接配置保存在 Git 忽略的 `.local/`。

2. 在另一个窗口应用迁移。

   ```powershell
   $env:MIGRATION_DATABASE_URL = (Get-Content .local/migration-database-url -Raw).Trim()
   $env:DATABASE_URL = (Get-Content .local/database-url -Raw).Trim()
   go run . migrate up
   go run . migrate status
   Remove-Item Env:MIGRATION_DATABASE_URL
   ```

3. 空库首次运行时创建管理员。密码由引导命令从环境变量读取；已有用户时，重复执行保留账户和密码。

   ```powershell
   $env:GATEWAY_BOOTSTRAP_PASSWORD = Read-Host '首个管理员密码' -MaskInput
   go run . bootstrap-admin admin
   Remove-Item Env:GATEWAY_BOOTSTRAP_PASSWORD
   ```

4. 仓库示例通过环境变量提供保留节点的 Token。首次在本地生成，之后启动时读取同一个值。开发库脚本已创建 Git 忽略的 `.local/` 目录。

   ```powershell
   if (-not (Test-Path .local/self-token)) {
       $bytes = [byte[]]::new(32)
       [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
       [IO.File]::WriteAllText((Join-Path (Resolve-Path .local) 'self-token'), [Convert]::ToBase64String($bytes))
   }
   $env:HOMEGUARD_SELF_TOKEN = (Get-Content .local/self-token -Raw).Trim()
   go run . serve
   ```

   打开[开发控制台](http://localhost:18447)。默认网关端口为 `18448`，控制面就绪端点为 `/healthz`。可设置 `GATEWAY_CONFIG` 指向配置文件的绝对路径。

## 修改管理页面

Gonja 模板位于 `internal/console/templates/`。`internal/console/styles.css` 统一引入基础样式以及站点、账户与系统、节点与审计的样式。修改 CSS、模板或脚本使用的样式类后，在仓库根目录用 Tailwind CSS 3.4.17 生成样式表，并将输出文件一同提交。

```powershell
npx --yes tailwindcss@3.4.17 -i internal/console/styles.css -o internal/console/static/console.css --content "./internal/console/templates/*.html,./internal/console/static/*.js" --minify
```

运行 `go build .` 会将模板、脚本和已提交的样式表嵌入可执行文件。正常运行 HomeGuard 无需 Node.js。

## 监听与站点

完整配置可参考[主节点示例](homeguard-main.toml.example)和[从节点示例](homeguard-node.toml.example)。两份文件都逐项标明必填条件和省略时的行为，复制到 `homeguard.toml` 后请替换域名并设置对应环境变量。

服务读取只读的 `homeguard.toml`。存在 `[control]` 时启动控制面，存在 `[gateway]` 且未设 `enabled = false` 时启动网关，至少需要其中一段。旧部署请将 `gateway.toml` 重命名为 `homeguard.toml`，把 `[data]` 改为 `[gateway]`，并补充节点凭据和控制面地址。两个组件合并部署的示例如下。

```toml
[app]
allowUpgrade = false
allowRestart = false

[control]
listen = "127.0.0.1:18447"
public_url = "http://localhost:18447"
self_token = "${HOMEGUARD_SELF_TOKEN}"

[gateway]
listen = "127.0.0.1:18448"
control_url = "http://127.0.0.1:18447"
control_token = "${HOMEGUARD_SELF_TOKEN}"
```

网关在本机决定是否连接、是否接受程序更新和单独重启。每次重连时控制面记录最新能力，只有当前连接可接受操作。旧配置省略 `allowRestart` 时仍允许单独重启。参见[节点权限与升级指南](docs/node-permissions.md)。

只部署中心时保留 `[control]` 并配置数据库。只部署网关时保留 `[gateway]`，填入中心的地址以及「节点管理」提供的 Token，即可独立运行，无需数据库连接。两个 Token 字段均可直接填写值，或使用示例中的整字段环境变量引用。网关通常按 `control_url` 和 `control_token` 注册。地址可以是可达的监听地址（如 `127.0.0.1:18447`），也可以是中心的公网 HTTPS 地址。

主节点可以直接用网关的 80/443 提供控制面。在 `[control]` 中设置 `access_in_gateway = true` 并重启，进入「网站管理」第一行的 **HomeGuard 控制面** 配置主入口、附加入口、访问日志和 HTTPS。该入口固定由本机 SELF 承载，直接使用控制面账号体系。SELF 自动连接本进程的控制监听地址，首次启动无需公网 DNS 或证书就绪。详见[启用、应急访问及回退](docs/control-site.md)。

控制面启动时确保保留节点 **ID 1** 存在，并将其认证摘要与 `self_token` 对齐。缺省或留空表示暂时不接受这个节点身份的连接，占位仍然保留。默认名称为 SELF，可在网页改名；重新启动会保留新名称。网页不能删除该节点、查看或轮换其 Token。更换凭据时修改配置或其引用的环境变量并重启控制面，同时更新使用此身份的网关。每个节点身份只接受一个活动连接。

在「节点管理」查看连接状态和最近心跳，在站点编辑页选择哪些节点承接该站点。升级前已有站点和默认新建站点分配给 ID 1。节点通过双向 gRPC 流接收配置并确认生效，正常代理流量直接访问本站点的上游。尚未取得配置或断线超过 15 秒租期时，节点返回 503。新登录、首次校验凭据和启用了访问记录的请求会与中心通信。

未匹配站点的 HTTP 请求默认返回 404。自 0.8.0 起，可以在「节点管理」点击节点行的「设置」，在「流量回退」中分别配置 HTTP 转发和 HTTPS 透传。HTTP 保留原始 Host 并设置 X-Forwarded-For，未匹配站点时不自动跳转。HTTPS 仅透传带有未匹配域名 SNI 的 TLS 连接，可选 PROXY protocol v1 或 v2。详见[节点回退与升级指南](docs/node-fallback.md)。

在「节点与四层网关」按节点配置 TCP 直转、首包特征、SNI / ALPN、TLS 透传或单层卸载。两个原入口的扩展开关默认关闭，额外端口默认未授权。只使用网站代理的用户无须维护四层规则。详见[监听授权、链路顺序和回退](docs/l4-gateway.md)。

原生 gRPC 与管理页面复用控制监听端口。跨网络连接宜用 HTTPS；在 Nginx / Caddy 终止 TLS 时，将路径前缀 `/homeguard.node.v1.Control/` 以 HTTP/2 转发到控制监听器（明文回源使用 h2c）。Cloudflare 公共橙云代理需要按其文档开启 gRPC，Cloudflare Tunnel 公共主机名目前不支持原生 gRPC。[Cloudflare gRPC 要求](https://developers.cloudflare.com/network/grpc-connections/)

从 0.6.0 开始，可在「证书管理」配置 DNS 账号、托管域名及 Let’s Encrypt 证书，在「网站管理」设置证书和强制 HTTPS。固定解析证书支持 DNS-01 和 HTTP-01，泛解析证书仅使用 DNS-01，并额外限制使用节点。控制面配置 `certificate_aes_key` 后启用，网站 HTTPS 和独立四层规则按需获取证书。支持导入私有证书链、根 CA 直签、上游客户端身份和按目标选择信任证书。详见[证书管理、节点下发和升级](docs/certificates.md)。

- 两个 `listen` 不同，控制端口接受任意 Host；数据端口仅按已启用站点的域名路由，未知域名返回 404。
- 两个 `listen` 相同时，默认仍按 `public_url` 的主机名分流到控制面。启用内置入口后按站点域名和 HTTPS 设置处理。需要通过 IP 加端口或 SSH 应急登录时，请给控制面保留独立监听地址。
- 控制平面域名为保留名称。`control.public_url` 是固定的 OIDC issuer，浏览器和外部应用均须能访问。开发可使用 HTTP 回环地址。对外接入时可在前置代理终止 TLS，并填写对应的 HTTPS 公共地址；网关自身继续监听 HTTP。
- 在「站点」中添加访问地址，例如 `http://nas.home.arpa:18448`，并让该域名解析到网关。上游支持 HTTP 或 HTTPS，可带路径前缀。HTTPS 默认使用系统信任根；使用自签名证书时可仅为该站点开启忽略证书校验。站点和授权的修改提交后对新请求生效。

「基础信息」中的「回源 Host」支持五种选项。假设请求发往 `nas.home:18448`、上游为 `https://storage.home:8443`：

| 选项 | 上游收到的 HTTP Host |
| --- | --- |
| 上游域名（默认） | `storage.home:8443` |
| 上游域名（无端口） | `storage.home` |
| 请求Host | `nas.home:18448` |
| 请求Host（无端口） | `nas.home` |
| 自定义 | 填写的值，例如 `photos.internal` |

IPv6 地址去除端口后保留方括号。五种模式均按上游 URL 连接，HTTPS 使用该 URL 的主机名校验证书。

### 站点缓存策略

在站点编辑页的「缓存策略」中选择不缓存、跟随上游、媒体文件强制缓存或静态资源强制缓存。新旧站点默认不缓存。每个站点可按路径设置有序的正则规则，单独指定不缓存、强制缓存、跟随上游或覆盖有效期。缓存规则不改变鉴权要求。详见[缓存策略、预览接口配置和管理 API](docs/cache-policy.md)。

### 上游身份传递

在站点编辑页选择「上游身份传递」，勾选上游需要的字段后保存。总开关和各字段默认关闭。修改立即应用于新请求。数据平面先检查本站会话和当前授权，再生成请求头。网关在回源时清除访客传入的七个默认头、本站配置的自定义同名头及其下划线变体，包括重复值和请求尾部字段。

打开公开站点会直接回源。访客只有控制台登录态时，公开站点收到匿名身份。数据平面只识别当前站点已经建立且仍有效的会话。

| 默认请求头 | 上游收到的值 |
| --- | --- |
| `X-HOMEGUARD-UID` | 账户的数字 ID，匿名为 `0`，独立密码为 `-1` |
| `X-HOMEGUARD-USERNAME` | 账户用户名，匿名和独立密码访问时为空 |
| `X-HOMEGUARD-EMAIL` | 账户邮箱，多个地址取排序后的第一个。其他身份或无邮箱时为空 |
| `X-HOMEGUARD-PASSWORD-ID` | 本次通过验证的独立密码记录 ID |
| `X-HOMEGUARD-PASSWORD-NAME` | 该独立密码在站点中的名称 |
| `X-HOMEGUARD-PASSWORD` | 该独立密码的实际值。只有勾选此项才会把密码交给本站上游 |
| `X-HOMEGUARD-DATA` | JSON 对象，含 `site_id`、`uid`、`method`、`username`、`email`、`password_id`、`password_name` 和 UTC 时间 `issued_at` |

三个独立密码专用头在其他身份下为空。JSON 中 `method` 为 `anonymous`、`account` 或 `password`，没有独立密码时 `password_id` 为 0。完整 JSON 不含密码原文。未加密时，单值头中含非 ASCII、控制字符、首尾空白或以 `b64url.` 开头的值会编码为 `b64url.` 加无填充 Base64URL，解码得到原始 UTF-8 字符串。完整数据头可直接解析为 JSON。

管理员可以填写或生成 32 字节的共享密钥，使用 43 字符的无填充 Base64URL 编码。保存后可以查看、复制、替换或清除密钥。密钥加密存库，查看和复制写入管理审计。设置密钥后，每个启用的头各携带一个 JWE Compact 值，包含空字符串的头也会加密。上游用同一密钥解密，限定算法为 `alg=dir`、`enc=A256GCM`。载荷类型为 `cty=application/json`，解密后将 UTF-8 内容解析一次 JSON。完整数据头解出对象，其余六个头解出字符串，包括 UID 和空字符串。[JWE 格式](https://www.rfc-editor.org/rfc/rfc7516) · [JWA 算法](https://www.rfc-editor.org/rfc/rfc7518)

上游使用这些头做登录判断时，应在验证 JWE 后核对受保护头中的 `typ=homeguard-identity+jwe`、`site_id`、`field`（实际 HTTP 头名的小写形式）、`htm`（请求方法）及 `htu`（对实际回源路径和查询串执行 SHA-256，再以无填充 Base64URL 编码）。同一请求的各字段共享 `iat`（Unix 秒）和 `jti`（随机请求 ID）。上游可限制签发时间窗口，核对各字段的请求 ID 一致，并按请求 ID 做一次性消费以防重放。使用明文请求头时，应限制上游只接受来自网关的连接。

## 账户与会话

点击导航栏中的用户名进入「我的账户」，可一次保存昵称、主邮箱和其他邮箱。用户名在创建账户时确定，此后无法修改。管理员也可以在「用户管理」中编辑这些资料。外部应用获准读取邮箱时，网关只提供主邮箱。使用第三方账户登录网关时，主邮箱和其他邮箱都可用于匹配。邮箱不区分大小写，同一地址只能分配给一个有效账户。当前邮箱无需验证，OIDC 中的 `email_verified` 为 `false`。升级时，已有多个邮箱的账户会按原有排序取第一个有效地址作为主邮箱，之后可以手动更换。

在「我的账户」中添加 Passkey 时，可选择先输入用户名，或让浏览器直接选择账户。登录时可直接点击「免用户名 Passkey 登录」，也可在用户名框输入账号，再点击右侧的钥匙图标。免输用户名需要支持可发现凭据的验证器。Passkey 绑定到控制面的访问域名，开发环境请使用 `http://localhost:18447`。浏览器将 localhost 作为可信来源；普通局域网域名的明文 HTTP 页面无法使用 WebAuthn。[WebAuthn 规范](https://www.w3.org/TR/webauthn-3/) · [安全上下文规范](https://www.w3.org/TR/secure-contexts/)

### 配置第三方登录

第三方登录使用 OpenID Connect。先向提供方登记网关为客户端，并将回调 URI 精确设置为 `{control.public_url}/login/external/{id}/callback`。例如开发环境中使用标识 `family` 时，回调为 `http://localhost:18447/login/external/family/callback`。在控制面的 `homeguard.toml` 顶层添加下列配置，每个提供方使用一个独立的 `[[external_oidc]]` 块。

```toml
[[external_oidc]]
id = "family"
name = "家庭统一登录"
issuer = "https://identity.example.com"
client_id = "homelab-gateway"
client_secret_env = "GATEWAY_FAMILY_OIDC_SECRET"
```

将客户端密钥放在指定的环境变量中。使用支持 PKCE 的公共客户端时可以省略 `client_secret_env`。重启网关载入配置后，用户先保存邮箱，再在「我的账户」启用所选提供方。外部登录只接受提供方已验证、且与本地账户匹配的邮箱。成功后签发网关自己的会话，后续打开管理页或访问站点只检查本地会话与授权。外部身份提供方只在用户选择这一登录方式时参与。

### 用网关账户登录外部应用

管理员在「外部应用」中为每个应用登记完整的登录回调地址、可选的登出回调地址和允许使用的用户。应用填写 issuer 或服务发现地址 `{control.public_url}/.well-known/openid-configuration` 即可获取授权、令牌、UserInfo、JWKS、内省、撤销和登出端点。开发环境可打开[服务发现文档](http://localhost:18447/.well-known/openid-configuration)。

普通用户在「外部应用」中只看到自己可访问的应用。支持由网关发起登录的应用可填写 `initiate_login_uri`，用户点击后网关将 `iss` 传给应用，再由应用生成授权请求。其余应用可从自身的登录页开始。

选择授权码流程（`response_type=code`）。机密客户端使用 `client_secret_basic`，创建或轮换时复制密钥。公共客户端使用 `none` 和 S256 PKCE。请求 `openid` 可取得账户标识，额外请求 `profile` 可取得用户名及昵称，`email` 提供主邮箱。客户端按标准验证签名、issuer、受众、有效期，以及请求中使用的 nonce。

| 创建应用时选择的 sub 来源 | 同一账户在应用中获得的标识 |
| --- | --- |
| 用户 ID | 数据库用户 ID 的十进制字符串 |
| 用户名 | 创建账户时确定的用户名。规范正整数用户名加上 `user:` 前缀，以区分数字 ID |
| 实例级随机 | 本实例中选择此模式的应用共享同一随机标识 |
| 应用级随机 | 每个应用取得独立、稳定的随机标识 |

已创建应用的 sub 来源固定。「每次授权」会在每次授权时询问用户。「首次授权」会记住确认过的权限，应用增加 scope 时再次询问。「无需显式授权」按应用的用户名单直接放行。客户端也可以通过 `prompt=consent` 主动要求确认，或使用 `prompt=none` 静默检查。

移除用户权限后，旧授权码、UserInfo 与令牌内省会反映撤权。外部应用自己建立的会话及离线验证过的 ID token 有各自的有效期；需要及时感知撤权的应用，可在后续访问时调用 UserInfo 或令牌内省。应用发起登出时可传入 `id_token_hint`、已登记的 `post_logout_redirect_uri` 和 `state`，用户确认后网关结束当前控制会话。

### 站点访问

公开站点直接回源。非公开站点可启用用户登录、独立密码或两种方式。用户登录可允许所有已登录用户或限制到指定名单。管理员访问代理站点也按站点策略判断。

在普通站点的「访问控制 → 路径白名单」中每行填写一条 Go 正则表达式。匹配对象为以 `/` 开头的路径，不含查询参数。命中任意一行就允许所有访客访问该路径，**适用于所有 HTTP 方法**，上游仍可自行鉴权。例如 `^/api/member/pricing$` 匹配 `/api/member/pricing?cycle=monthly`，不匹配 `/api/member/pricing/history`。留空则不额外放行。详见[路径白名单与升级说明](docs/path-allowlist.md)。

每个站点可以加入一个网站组，也可以不分组。站点和网站组**叠加授权**，任一来源允许即可访问。任一方公开会使站点允许匿名访问。账户可以同时加入多个用户组。指定名单既可以选单个账户，也可以选择用户组。例如本站直接允许小李，网站组允许「家人」，小李同时属于「家人」，移除直接授权后小李仍能访问。编辑页会列出各来源和最终范围，保存前提示重复授权和撤销后仍生效的来源。

网站组可以配置共享独立密码。同一条共享密码用于不同站点时分别签发站点会话。允许向上游传递密码原文的成员站点也会传递用于登录的组密码，请核对上游可信范围。站点和网站组列表可按用户或用户组筛选，包含公开、所有已登录用户和匹配的显式授权。按用户会展开其组成员关系，按用户组则检查对该组的授权。站点列表还可按所属网站组筛选，悬停在权限或节点上查看完整内容。

「复制新建」打开新站点草稿，默认勾选所有配置，可逐条取消独立密码，也可以取消网站组、回源、密钥等选项。更换主入口和重复的附加入口后保存。服务端将所选密码和密钥按新站点重新加密，保留启停状态和到期时间。副本可独立修改。组密码随组继承，会话、历史日志不复制。放弃草稿不会写入新站点。

在「用户管理」中新建或编辑用户时，管理员可填写最多 500 个字符的备注，也可在列表中按备注搜索。备注仅在管理员的用户管理页面和管理 API 中提供，个人资料、登录响应和管理审计不包含备注正文。调用 `/api/users` 下的创建或更新接口时，省略 `admin_note` 保留已有备注，传空字符串清除备注。

在「用户管理」中点击「删除」，核对用户名后确认。账户立即从列表移除，已有会话与授权失效。系统保留至少一名已启用的管理员。用户和站点的删除均为软删除，数据库保留历史记录。重新使用同一用户名或域名创建的对象具有独立 ID 和授权。

站点可登记一个主入口和多个附加入口，每个域名只能属于一个站点。按浏览器实际访问的地址填写 HTTP 或 HTTPS 及非默认端口。若由 Caddy 提供 HTTPS，入口可填 `https://app.example.net`，Caddy 仍通过 HTTP 连接 HomeGuard。独立密码登录后通过站内路径返回原页面，账户登录的 OIDC 回调使用当前入口登记的完整地址。

首次访问非公开站点时，浏览器停在该站点域名下的登录中间页。如果站点启用账户登录，页面会向控制面查询当前账户是否获准访问。获得授权后，浏览器自动通过标准 OIDC 授权码流程和 PKCE 建立本站会话，并返回原域名、路径和查询参数。当浏览器可能屏蔽跨站 Cookie 时，网关会再执行一次顶层 `prompt=none` 检查。没有可用账户时回到中间页，显示该站点启用的手动登录方式。当前账户无权访问时，可选择「切换账户登录」，成功后返回原入口和路径。独立密码只提交给本站数据平面。已有独立密码过期时，同样会尝试可用账户，无法继续时显示到期提示。

每个入口的 OIDC 回调地址为该入口加 `/_gateway/oidc/callback`。网关会话 Cookie 在回源前剥离。账户禁用或控制面注销会使关联站点会话失效，移除某站点授权只影响该站点的后续请求。已建立的长连接在重连时重新鉴权。

站点列表支持搜索及按状态、节点、权限和记录模式筛选。编辑站点时，可从左侧目录或手机顶部的分区列表跳转到「访问控制」，选择公开或非公开、登录方式和用户范围。切换模式会保留上次保存的选项，暂未启用的选项不参与鉴权。修改名单后要先在指定用户模式下保存，才能保留本次变更。

请先保存站点设置，再单独管理每一条密码。「独立密码」支持手动输入或随机生成密码、设置到期时间、停用与重新启用。密码登录只在当前站点签发会话，停用后立即阻止后续请求，重新启用需要重新登录。管理员点击眼睛可以显示或隐藏当前行，也可以直接点击复制，密码初始保持掩码。备份和还原数据库时应一并保留密钥表。

## 系统管理

管理员从导航栏打开「系统管理」，选择设置分类后修改全站设置。更改提交后生效，并写入管理审计。

| 标签 | 配置与行为 |
| --- | --- |
| 注册与登录 | 默认关闭公开注册。可选择完全开放，或逐行填写允许的完整邮箱域名。域名匹配忽略大小写，注册不发验证邮件。三种策略均保留已有用户的登录能力。新注册账户为普通用户。 |
| 邀请码 | 新建邀请码支持按需查看、复制和复制完整注册链接。升级前仅有摘要的旧码仍能使用，无法还原原文。默认 7 天有效，可改期、延长或停用。有效邀请可以越过公开注册策略。成功注册才消费邀请码，同一码只允许一人注册。 |
| 登录有效期 | [系统登录和站点签发时长](docs/invitations-and-sessions.md)分别配置，默认均为 12 小时，仅作用于新签发的会话。账户登录的站点会话同时受系统会话剩余时间限制。 |
| 备案号 | 已配置的 ICP、公安和其他备案显示在控制面登录页底部。ICP 链接指向工信部，公安记录按编号链接查询页并显示公安图标，其他备案填写名称和查询网址。 |
| 前置代理 | 默认记录 TCP 对端地址。按实际部署选用 X-Forwarded-For、X-Real-IP 或 CF-Connecting-IP，并填写可信代理 IP 或 CIDR。多层代理使用 X-Forwarded-For 时应信任链路中受控的各跳。该设置仅用于识别地址，网关继续提供 HTTP 服务。 |
| 验证码 | 填写一组 Cloudflare Turnstile Site Key 和 Secret Key，可分别要求注册（含邀请）、控制面登录、站点独立密码验证完成人机验证。控件使用的控制面和站点域名须列入 Cloudflare 配置。现有会话、静默 OIDC 查询不触发验证。启用后，登录 API 的 JSON 参数为 `cf-turnstile-response`。 |
| 邮件服务 | SMTP 支持 STARTTLS、隐式 TLS 和匿名明文中继。填入发件地址和可选 SMTP 登录凭据，保存后可向指定收件人手动发送测试邮件。「发信服务」预留给服务商适配器。注册和登录不自动发信。 |
| 杂项设置 | 「错误页面显示站点名称」默认关闭。开启后，已匹配站点的网关错误页会在页面标题和浏览器标签中显示站点名称。正常的站点登录页始终显示名称。 |

使用 Nginx 时，将其地址加入可信代理，并保留浏览器访问的域名及非标准端口供站点路由和验证码校验。使用 Cloudflare 时可从官方清单核对来源网段。[Cloudflare IP 地址段](https://www.cloudflare.com/ips/)

```nginx
proxy_set_header Host $http_host;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

选择单值 IP 头时，由前置代理覆盖客户端传入的同名头。Turnstile 会校验实际域名和操作类型。正式联调使用登记了相应域名的密钥；Cloudflare 公共测试密钥的响应使用固定域名并省略操作类型。[Cloudflare 测试响应说明](https://developers.cloudflare.com/turnstile/troubleshooting/testing/#validation-response)

备案号的公示位置和查询链接参照工信部与公安机关说明。公安图标取自新乡市公安局公开页面。[工信部备案说明](https://gsca.miit.gov.cn/bsfw/bszn/art/2020/art_82d75f07581447f5a8cf74db402554f2.html) · [公安备案办事指南](https://gaj.xinxiang.gov.cn/bsfw/bszn/wlaqgl/1309662.html)

## 四层日志、访问日志和审计

管理员可在「四层日志」按连接 UUID 串起 TCP 首包判定、TLS 卸载后识别、回退和断开，查看关闭方、双向字节数、时长和平均速率。连接尚未结束时也可检索已收到的事件。详见[四层日志范围、计数与保留](docs/l4-logs.md)。

「访问日志」记录网关处理站点请求的结果，支持不记录、基础信息（默认）、详细信息。可查看请求时间、来源、站点与目标、路径和参数、状态、长度、耗时、验证方式及会话关联编号。可从一次登录反查关联请求。访问日志异步批量上报，故障或过载时可能丢失。参数名脱敏不能覆盖所有自定义内容，启用前请核对隐私要求。详见[访问日志范围、追溯和清理](docs/access-logs.md)。

「审计日志」仅对管理员开放。站点列表的「审计」可直接按主入口域名筛选。账户登录、OIDC 登录、独立密码登录的成功与失败均独立记录。站点的「站点鉴权审计」独立控制准入判断的审计范围，公开和非公开站点使用同一配置。

| 模式 | 审计中可见的信息 |
| --- | --- |
| 关闭（默认） | 保留登录事件，普通请求的准入判断不进入审计。 |
| 简略 | 每次准入判断的时间、入口域名、来源 IP、鉴权方式、结果及可用的用户和原因。公开请求记录为公开准入。 |
| 详细 | 在简略信息上增加 HTTP 方法、原始转义路径和 URL 查询字符串。请求正文、POST 表单数据和网关内部认证回调参数不写入鉴权审计。 |

两种日志都支持搜索和多选网站组、站点、入口域名、用户组、用户名。组筛选按当前成员关系计算。路径支持包含、前缀、后缀、完全匹配和正则。浮动分页栏可查看总数、翻页或选择每页 20、50、100、200 条。详见[筛选访问和审计日志](docs/access-logs.md#筛选访问和审计日志)。

可选择快捷时间范围，展开「高级筛选」可设置更多条件。审计日志可按时间（UTC+8）、事件、鉴权方式、结果、外部应用、来源 IP / 网段、原因、HTTP 方法及查询参数等组合筛选。外部应用支持按名称、数字 ID 或 Client ID 查询。选择「外部应用授权」可查看最终授权结果，包括用户拒绝授权、应用未允许该账户，以及静默登录需要交互。记录只包含账户、应用、来源 IP、时间与结果。管理后台的页面浏览不产生站点访问记录。

选择「管理操作」可以查询用户和站点的创建、修改、删除，独立密码的管理、查看与复制请求，以及首次管理员初始化。记录含操作者、入口（页面、API 或命令行）、目标、时间和结果。保存设置时，权限、授权名单 ID、回源 Host 模式等摘要可在记录中展开。可按操作类型及目标名称或 ID 筛选。站点关闭访问记录时，管理审计仍然生效。复制请求表示网关处理了该条凭据的读取，实际剪贴板写入结果由浏览器提示。

失败尝试只保留原因和按账号或站点区分的带密钥指纹。独立密码登录成功的记录关联当时的站点密码条目，管理员主动查看时才会读取其值。

在「审计日志」中打开「手动清理指引」，选择保留天数、事件范围、结果或站点，生成用于预览和清理的 PostgreSQL 命令。由管理员自行连接数据库、核对影响范围并执行。网关运行账号只具备审计表的读取和追加权限。

## 数据库与测试

迁移位于 `sql/`，使用 golang-migrate，启动前显式执行。版本 1–4 建立基线、用户、站点、OIDC 会话和回源 Host 配置。版本 5–9 依次添加独立密码、审计、多域名入口、访问记录模式及软删除。版本 10 保存静默 OIDC 检查状态。版本 11 添加两种移除端口的 Host 模式，回退时映射回使用同一域名且保留端口的旧模式。版本 12 增加管理审计字段。版本 13–15 添加账户邮箱、Passkey 和外部登录配置及短期登录请求。版本 16–19 增加注册策略、邀请码、验证码、可信代理、备案与邮件配置。版本 20 添加站点上游身份请求头及密钥配置。版本 21 添加全站错误页显示设置。迁移使用 `MIGRATION_DATABASE_URL` 指定的库和账号执行 DDL。通过 `MIGRATION_RUNTIME_ROLE` 指定接收授权的运行角色，也可以从 `DATABASE_URL` 的用户名取得。迁移为该角色授予业务所需的权限以及版本表的只读权限。`migrate status` 是只读操作。`migrate down N` 回退指定步数，回退业务迁移会删除相应数据。已有软删除历史时，回退到版本 8 或更早需要从迁移前备份恢复。

版本 22–24 添加昵称与主邮箱，登记外部应用、用户标识和授权范围，并保存短期的授权确认请求与会话认证时间。版本 25 添加节点、站点分配和节点鉴权修订号。

版本 26 为公开站点保留上次非公开时的用户范围和登录方式。只有当前访问模式参与鉴权。切换至所有已登录用户、关闭账户登录或公开时保留原指定名单，切回指定用户后可直接使用。主动取消的授权和已删除账户不会恢复。外部应用切换至所有用户也保留原名单。

版本 27 新增网站组、用户组及授权关系，版本 28 增加登录有效期和新邀请码密文，版本 29 新增访问日志与站点会话关联。版本 30 保存每个节点最近一次上报的能力和时间。版本 31 增加证书管理、节点授权及站点 HTTPS 设置。版本 32 新增每次签发与续期的独立历史记录。版本 33 新增节点回退设置。版本 34 增加管理员备注，版本 35 新增日志检索索引，版本 36 新增内置控制面站点，版本 37 新增站点路径白名单，版本 38 新增站点缓存策略，版本 39 扩展证书管理，版本 40 新增四层配置和引用，版本 41 新增独立的四层日志。请按[四层日志升级与回退指南](docs/l4-logs.md#升级与回退)停服、备份、迁移，确认 `version=41 dirty=false` 后再启动控制面。旧版本另请参阅[0.13.0 四层网关和证书](docs/l4-gateway.md#升级与回退)、[0.12.0 站点缓存](docs/cache-policy.md#升级与回退)、[0.11.0 路径白名单](docs/path-allowlist.md#升级与回退)、[0.10.0 控制面入口](docs/control-site.md#升级与回退)、[0.9.0 日志与备注](docs/access-logs.md#升级与清理)、[0.8.0 节点回退](docs/node-fallback.md)、[0.7.0 证书签发记录](docs/certificates.md)和[0.5.0 节点权限说明](docs/node-permissions.md)。

在仓库根目录执行以下命令，检查代码、运行单元测试并构建网关。构建产物包含管理页面和样式。

```powershell
go mod download
go vet ./...
go test ./...
go build -o .local/gateway.exe .
```

GitLab CI 检查脚本语法和生成的样式表，在 Go 作业中构建网关和集成测试程序，再在独立的 PostgreSQL 18.7 数据库中验证迁移、回滚和网关端到端行为。手动运行集成测试时，请将 `DATABASE_URL` 指向已完成迁移的专用测试库，确保库中已有名为 `admin` 的管理员。测试会创建临时账户和站点。

```powershell
$env:GATEWAY_TEST_BINARY = (Resolve-Path .local/gateway.exe).Path
$env:GATEWAY_TEST_ADMIN_PASSWORD = Read-Host '测试库 admin 密码' -MaskInput
go test -v -count=1 ./integration
Remove-Item Env:GATEWAY_TEST_ADMIN_PASSWORD
```

要演练分批更新，请在仅有一个管理员的隔离库上设置上述测试变量，再将 `GATEWAY_TEST_SINGLE_ADMIN` 设为 `1`，`GATEWAY_TEST_LEGACY_GATEWAY` 设为旧版 HomeGuard 可执行文件的绝对路径。执行 `go test -v -count=1 ./integration -run '^(TestSeparateNodeRoles|TestSeparateGatewayLoginAndRevocation)$'`。这两项测试用新版控制面配合旧版纯网关，验证节点分配、登录和授权撤销。完成后清除测试变量。
