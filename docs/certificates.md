# HomeGuard 证书管理与升级

控制面管理 Let’s Encrypt 订单、私有 CA 和导入的证书。网关按网站绑定与四层规则取得所需材料，在内存中使用。由前置代理终止 TLS 的站点可继续运行。控制面自身的 HTTPS 和 gRPC 入口仍需独立配置，避免节点启动时依赖尚未下发的证书。

## 网站与四层服务如何选证书

「证书管理」分为四类。保留现有 ACME 配置和 DNS 账户即可继续使用原网站功能。新功能也要求控制面配置有效的 `control.certificate_aes_key`。

| 管理页 | 何时选择 | 私钥用途 |
| --- | --- | --- |
| 服务器证书 | 网站 HTTPS 绑定，或四层 TLS 卸载规则 | 网关向接入客户端证明服务身份。可申请 ACME、导入或由私有 CA 签发 |
| 客户端证书 | 新建回源 TLS 连接，上游要求客户端证书 | 网关向上游证明自己的身份。支持导入或由私有 CA 签发 |
| CA 证书 | 签发上述两类身份，或显式指定回源信任锚 | 签发私钥仅存于控制面。只查看链或用作信任锚时仅需公开证书 |
| 信任证书 | 回源目标使用内部 CA 或独立自签服务器证书 | 仅上传公开证书，按目标单独信任 |

### 新建私有 CA 与签发身份

1. 在「CA 证书」新建根 CA，填写名称、主体通用名、可选组织和有效天数。可将其中一张设为默认签发 CA。新建根直接签发应用证书，系统不创建下级 CA。
2. 在「服务器证书 → CA 签发」选择 CA，填写主体与客户端实际使用的域名或 IP 地址（SAN）。例如内网网关提供 `mqtt.example.com` 时，将此名称写入 SAN。若使用通配域名，还需在证书详情中授权节点。
3. 在网站的 HTTPS 设置或四层 TLS 卸载规则中选择服务器证书。需要客户端信任时，在 CA 详情中下载**公开证书**，核对指纹后再安装到受控客户端。控制面不提供签发私钥的下载或节点分发。
4. 如上游采用双向 TLS，在「客户端证书」签发网关的客户端身份，配置上游信任相应的 CA，再在四层回源设置中选择该身份。入站服务器证书和出站客户端证书分别选择。

新建证书使用 ECDSA P-256，支持 1 至 3650 天。签发的应用证书有效期不超过所提供签发链的最早到期时间。默认 CA 只影响签发选择，不会自动改变回源信任。导入与本地签发的身份不会加入 ACME 自动续签队列。到期前请创建新身份，更新引用并验证实际握手，再移除旧记录。

### 导入、补链与查看

每类证书的「导入证书」均可选择 PEM 文件或直接粘贴文本。先放当前证书，再依次放直接签发者和它的上级，最多 16 张。私钥单独提交一份未加密的 PEM，保存后由控制面的 AES 密钥加密保护。只需检查服务器或客户端证书时可以省略私钥，此时记录仅供查看，不能用于网站绑定、网关身份和签发。表单校验失败后需重新选择文件。证书名称在同一环境中不可重复。

可以仅导入一张中间 CA，再分步导入上级。导入的 CA 具备签发用途并提供匹配的签名私钥后，也能直接签发应用证书。缺少上级时，详情会标注不完整的路径，可在「补充上级证书」中按原链顺序追加公开证书。单独导入 CA 或信任证书后，系统还会按实际签名关系自动补齐可用的上级。已提供的证书顺序保留，自动找到的节点单独标出。同名签发者不能替代签名验证。单张自签证书的链在它自身终止。

在「查看证书链」展开各级证书，可核对主体、签发者、有效期、用途和 SHA-256 指纹，也可以跳到关联证书或筛选四层规则。页面分别显示提供的链、签发关系和引用此证书的配置。链能连到根只说明签发路径可验证。四层引用也包含已停用规则，实际生效状态请在节点上确认。作为 TLS 身份使用时，网关随叶证书发送已知中间证书，一般不发送根。

### 配置回源信任

例如上游地址为 `[fd00::10]:8883`，证书 SAN 包含 `broker.internal.example`。回源启用 TLS，ServerName 填 `broker.internal.example`，选择内部 CA 的公开根作为信任锚。若服务器使用独立自签证书，直接在「信任证书」导入该公开证书并选用。保留证书校验。勾选忽略校验仅影响该目标，无法解决网络、协议或客户端认证错误。

没有选择专用信任锚时使用系统根。指定证书时仅使用该条目的第一张证书作为本目标的信任锚，其他上级只用于核对链关系。不同目标的信任互相隔离。TLS 透传时原客户端与上游直接握手，网关不出示证书，也不重建回源 TLS。

### 版本 39 与 40 的升级和回退

当前版本 0.14.0 使用数据库版本 41，见[四层日志迁移说明](l4-logs.md#升级与回退)。以下步骤说明 0.13.0 引入的证书与四层配置变更。直接升级到 0.14.0 时，用最新版迁移至 41 并按下文备份证书密钥。

从数据库版本 38 升级前，停止连接该库的控制面，分别备份数据库、现有配置、二进制与原 AES 密钥。按[部署指南](deployment.md)使用迁移角色执行 `migrate status`、`migrate up`，确认 `version=40 dirty=false` 后启动新版。版本 39 扩展已有证书表，版本 40 增加四层配置与证书引用关系。原 ACME 订单、授权、站点绑定和续期记录保留。升级本身不会增加监听端口。

回退前，先将使用新身份的站点切回可用的原有 ACME 证书或恢复前置代理，再核对强制 HTTPS 设置。停控制面并完整备份当前库与密钥。仅当确认可以丢弃新四层配置、首包特征及所有导入和本地签发的证书（含 CA 私钥）时，才可从 `version=40 dirty=false` 使用 0.13.0 程序执行 `migrate down 2`。核验 `version=38 dirty=false`，还原旧版程序和配置。回退会解绑已移除的服务器证书，保留独立跳转与原有 ACME 待切换设置。**重新升级无法恢复已删除的私有 CA 或证书**，需依靠备份。

## 0.7.0 签发记录与版本 32 迁移

从 0.6.0 或 0.6.1 升级时先停止控制面并备份原库、配置和 AES 密钥。在管理机上使用 0.7.0 二进制加载原有 `migration.env`，按下方命令从 `version=31 dirty=false` 升级，确认 `version=32 dirty=false` 后启动新版控制面。已有证书、私钥、站点绑定、DNS 账号与续期计划保持原样。此版本的签发记录无需修改网关配置。

打开「证书管理 → 服务器证书 → 签发记录」查看两个环境的 ACME 记录，或在证书详情中查阅该证书的记录。每次领取任务时写入一条快照，包含证书编号、域名、验证方式、签发环境、触发原因与开始时间。任务结束后补充结果、结束时间、到期时间或脱敏失败摘要。通过证书编号和尝试次数可以对照控制面日志。升级前的尝试不补录，删除证书会保留签发历史。

回退到 0.6.x 时先停止控制面和备份当前库。确认版本为 32，且可以丢弃新增的签发历史后，使用 0.7.0 程序执行 `migrate down 1`。确认版本回到 31 且 `dirty=false` 后启动旧版。原证书与凭据保留。

## 从 0.5.0 升级到 0.6.0

1. 记录原程序版本、站点入口、节点分配和代理配置。停止所有连接该库的控制面，按[部署指南](deployment.md)备份 PostgreSQL、原二进制和配置。分离部署的网关无数据库迁移。控制面离线超过 15 秒，节点的业务快照租约会过期，请安排维护窗口。
2. 在管理机安装 0.6.0 程序，沿用原迁移账号和运行角色。确认旧库为 `version=30 dirty=false`，再执行下列升级命令。更早的库另请核对[节点权限与上报](node-permissions.md)及其引用的历史迁移说明。遇到 `dirty=true` 时停下并检查数据库和迁移日志。

```bash
(
  set -ea
  . /opt/homeguard/migration.env
  /opt/homeguard/homeguard migrate status
  /opt/homeguard/homeguard migrate up
  /opt/homeguard/homeguard migrate status
)
```

3. 确认 `version=31 dirty=false` 后用原配置启动新版控制面。第 31 版只增加证书相关表与授权。原站点不绑定证书，不新增跳转，也不会发起签发。无需重新初始化管理员。
4. 确认节点重新连接。逐个升级入口网关，再添加新配置并在本机重启。旧程序不能识别新字段。旧节点不能处理 HTTP-01 或接收私钥，启用强制 HTTPS 的站点会从旧节点的路由中移除。
5. 先用独立测试域名验证下发、登录回调、附加入口、授权和撤权，再开启 301。浏览器可能缓存永久重定向。

**回退到 0.5.0** 之前先恢复站点原有 TLS 入口，停控制面并备份当前库。确认当前为 31 且接受删除全部 DNS 账号、域名映射、证书、ACME 账户和 HTTPS 配置时，使用 **0.6.0** 程序加载相同迁移环境，执行 `/opt/homeguard/homeguard migrate down 1`。再次检查 `migrate status` 为 `version=30 dirty=false`。恢复旧配置，去掉下文的三个新字段，再启动旧程序。若需保留证书数据，保管好回退前的数据库备份和配套 AES 密钥。

## 配置控制面和网关

在受保护的本机环境用 `openssl rand -base64 32` 生成一次随机密钥，写入控制面的 `/opt/homeguard/homeguard.env`，变量名为 `HOMEGUARD_CERTIFICATE_KEY`。建议文件权限为 `root:root 0600`，密钥与数据库分开备份。将下列字段合并到现有 TOML 的相应段，保留原有地址和 Token。

```toml
[control]
certificate_aes_key = "${HOMEGUARD_CERTIFICATE_KEY}"
acme_staging = true

[gateway]
https_listen = "0.0.0.0:18449"
```

- **控制面**支持直接填写 32 字节密钥的 Base64 值或整字段引用环境变量。省略 `certificate_aes_key` 时关闭证书功能。首次启用会保存加密校验值。更换为不匹配的密钥，或仍有站点绑定、待切换或跳转时移除密钥，控制面会拒绝启动。请恢复原密钥。当前没有在线换钥功能。
- **签发环境**固定使用 Let’s Encrypt。`acme_staging = true` 使用[测试目录](https://letsencrypt.org/docs/staging-environment/)，仍需真实的域名控制权并会写入真实 DNS 或查询公网入口。测试证书不受正常浏览器信任。省略或设为 `false` 使用正式目录。两个环境分别保存 ACME 账户、证书、站点绑定与跳转，只处理当前环境的签发和下发。DNS 账号与域名映射共用。切换环境会改变整台控制面的生效配置，请勿在生产库上随意切换。上线需在正式环境重新申请和绑定。
- **网关**保留原 `gateway.listen` 作为 HTTP 入口。新增的 `https_listen` 必须使用独立端口。例如将公网 TCP 80 转至原 HTTP 端口、443 转至 18449，保留原始 Host 和 TLS SNI。也可以仅在开放四层扩展的监听器配置 TLS 卸载和回源证书，无需另设 `https_listen`。请结合实际网卡和防火墙限制监听范围。只运行控制面时无需添加网关段。
- **传输**启用本机 TLS 后，`gateway.control_url` 必须为 HTTPS，合并部署可用 `http://127.0.0.1:18447` 等回环 IP 地址。跨主机要保护控制面 gRPC 入口，限制明文 h2c 回源只对可信代理开放。节点 Token 持有者可作为该节点连接并获得分配的私钥，请妥善保管并在泄露后及时轮换。

## 选择验证方式

在「证书管理」下可分别管理 DNS 提供商、域名和证书。申请时确认 Let’s Encrypt 服务条款。固定解析证书可含一个或多个具体域名，可选 DNS-01 或 HTTP-01。泛解析证书可以混合具体域名和通配符，仅支持 DNS-01。`*.example.com` 可覆盖 `nas.example.com`，不覆盖 `example.com` 或 `a.b.example.com`。需要根域名时请单独添加。

### DNS-01

先在「DNS 提供商管理」保存账号，每个账号单独命名。尽可能只授权所需 DNS 区域的查询及 TXT 记录的查询、添加、删除操作，并限制来源地址。账号密钥不会发送到网关。

| 提供商 | 所需凭据 | 备注 |
| --- | --- | --- |
| 阿里云 DNS | AccessKey ID 和 AccessKey Secret | 使用 libdns/alidns 及[阿里云公共解析接口](https://help.aliyun.com/zh/dns/api-alidns-2015-01-09-endpoint) `alidns.aliyuncs.com`，默认地域配置为 `cn-hangzhou` |
| 腾讯云 DNSPod | SecretId 和 SecretKey | 使用 `dnspod.tencentcloudapi.com` 的 CreateRecord、DeleteRecord 接口 |
| Cloudflare | API Token | 需要读取对应区域及编辑 DNS 的权限 |
| Dynadot | API Key 和 Secret Key | 使用兼容 libdns 的 [REST v2 适配器](https://www.dynadot.com/domain/api-document)，该接口仍为 Beta |

阿里云和腾讯云的账号标识可明文保存。控制面用 AES-256-GCM 加密 SK、Cloudflare Token、[可用于旧接口的 Dynadot API Key](https://www.dynadot.com/help/question/find-API-settings) 及配套 Secret、ACME 账户密钥、证书链和私钥。编辑时留空保留原密钥。

在「域名管理」登记实际托管的 DNS 区域。例如将 `example.com` 交给账号 A，`lab.example.com` 交给账号 B。为 `nas.lab.example.com` 验证时，控制面按 DNS 标签边界为 `_acme-challenge.nas.lab.example.com` 选择最长匹配，使用 B。可显式登记通过 NS 委派的挑战区域，不会跟随 CNAME 改用其他账号。Dynadot 仅支持其托管域名下的挑战子记录，不支持把挑战名本身当成该服务商的区域根。

从 0.10.1 起，控制面写完本次订单所需的 TXT 后，按完整记录名分组，并行检查不同记录名，共用 12 分钟的传播等待时间。例如 `example.com` 和 `*.example.com` 都需要验证时，两条 TXT 都会追加到 `_acme-challenge.example.com`。每台返回有效权威应答的服务器都要在同一次应答中给出这两条值，其他 TXT 不影响判断。所有记录名就绪后才通知 Let’s Encrypt。若某个授权已被复用，只检查实际写入的值。

控制面通过系统 DNS 查找托管区域的 NS 及其地址，优先向这些公网地址直接查询 TXT。直查使用出站 UDP 53，应答截断时改用 TCP 53。权威服务器只返回部分记录或明确表示记录不存在时，控制面会继续等待。

只有找不到可用的权威服务器或本轮没有收到有效权威应答时，才回退到系统解析器。同名多值首次回退时，控制面会等到传播检查开始至少 5 秒后再查询，以降低缓存不完整结果的概率。回退后仍可能受本机或上游递归缓存影响。如果未查到可用的 NS 地址，等待期间每隔至少 30 秒会重试查找。

验证结束后，控制面按本次写入的记录逐条清理。若签发期间异常停机，请核对残留 TXT，避免误删其他并行申请的记录。从 0.10.0 升级此修复只需更新控制面，无需迁移数据库或修改配置。

### HTTP-01

所有申请域名都要对应已启用的站点入口，指向相应网关并能通过公网 **80 端口** 访问。无需 DNS API 凭据。控制面向各域名对应站点分配的所有节点主动发送短期挑战，等待节点确认后再通知 CA。多节点须全部在线且支持该功能。请同时检查公网 IPv4 和 IPv6 路由。

将 `/.well-known/acme-challenge/` 保留原 Host、路径和参数转到 HomeGuard HTTP 监听，放在代理层登录、重定向和其他 ACME 客户端规则之前。HomeGuard 在站点权限和强制跳转前只响应有效域名与令牌匹配的 GET 请求。验证后清理挑战。参见 [Let’s Encrypt 验证方式](https://letsencrypt.org/docs/challenge-types/)。

## 绑定、下发和续签

在站点列表或编辑页打开「HTTPS 与证书」。优先选择覆盖全部入口的证书。只覆盖主域名的证书也可选，未覆盖的附加入口无法使用它完成 TLS 握手。仅覆盖附加入口的证书列在不可用分组。可在「新申请」下按单域名或多域名申请，手动调整域名和验证方式。

- **快捷申请**在签发成功后一起切换证书和强制跳转。在此之前保留当前服务，失败后可重试。重新保存已有选择可取消待切换，已提交的申请仍独立存在。
- **固定解析**按已启用站点的绑定、入口域名和分配自动授权，也能独立用于引用该证书的四层规则。**泛解析**在这两种场景下均需在证书详情中勾选节点。红色未授权项允许绑定网站，未获授权的节点不会收到这把私钥。替换前应先核对所有目标节点。多域名证书共享同一私钥，信任范围不同的站点建议拆分证书。
- **强制 HTTPS** 要求主入口和所有附加入口都登记 `https://`，以保证 Cookie 和 OIDC 回调正确。所有入口都应先具备可用的 HTTPS 服务。也能由前置代理终止 TLS，独立启用 301。此时需在系统设置中配置可信代理范围和转发模式，并让代理覆盖写入 `X-Forwarded-Proto`，防止出现跳转循环。
- **节点同步**在启动、重连、分配变化、授权变化和签发成功时推送完整业务快照。网关不写证书文件，使用内存里的密钥完成握手。撤权更新后停止使用相应证书，断线超过租约也会失效。Linux 发布构建使用 [Go runtime/secret](https://pkg.go.dev/runtime/secret) 处理密钥解析并清理临时私钥字节。堆对象释放依赖垃圾回收，不能保证所有内存立即擦除。撤权不能追回已被复制的私钥。
- **ACME 续签**在剩余有效期为证书寿命的三分之一或 30 天时启动，取较短者。失败后保留尚未到期的旧证书，6 小时后自动重试，也可以从证书详情手动重试。删除管理记录不会在 CA 吊销证书。

## 签发日志与故障定位

从 0.6.1 起，签发任务会将分阶段的结构化日志写入控制面进程的标准错误流。单独升级到 0.6.1 仍使用数据库版本 31。使用 systemd 的部署可在控制面主机实时查看，或按证书编号查找，例如证书 #1。

```bash
sudo journalctl -u homeguard.service -f -o cat -g 'certificate\.'
sudo journalctl -u homeguard.service --since '24 hours ago' --no-pager -o cat \
  | grep -E 'certificate\..*cert_id=1([[:space:]]|$)'
```

对照 `cert_id` 和 `attempt` 跟踪同一次申请，`staging=true` 表示测试环境。请重点查看首次出现的错误以及后续清理结果。

| 事件 | 检查方向 |
| --- | --- |
| `certificate.dns.resolve_failed` | 托管区域、服务商配置和密钥解密 |
| `certificate.dns.append_failed` | 确认 `zone` 是实际托管区域，再看账号权限、网络、配额和服务商错误码 |
| `certificate.dns.pending` | 对照 `source`、`matched_values` 和 `expected_values` 判断哪组 TXT 尚未齐全 |
| `certificate.dns.wait_failed` | 核对托管区域和权威解析。若 `source=system`，再检查出站 DNS 连通性与递归缓存 |
| `certificate.dns.cleanup_failed` | 核对删除权限及残留 TXT，保留仍用于其他申请的记录 |
| `certificate.http.present_failed` | 站点是否启用、入口节点是否在线并确认挑战 |
| `certificate.acme.obtain_failed` | 结合前序挑战结果和 CA 错误分类判断 |
| `certificate.order.publish_pending` | 已保存签发结果，等待网关确认 |

当 `source=authoritative` 时，`authoritative_replies` 表示本轮收到的有效权威应答数，`matched_values` 取这些应答中匹配数的最小值。例如 `matched_values=1 expected_values=2` 表示至少一份应答只包含本次申请所需的两条值中的一条。当 `source=system` 时，匹配数来自系统解析器。

可在申请期间用 `dig +short NS example.com` 查看托管区域的 NS。如果其中一台是 `ns1.example.net`，执行 `dig +norecurse @ns1.example.net _acme-challenge.example.com TXT`，核对 `aa` 标志和应答，与本机 `dig _acme-challenge.example.com TXT` 比较。分享查询结果前请遮盖 TXT 值。

四家 DNS 提供商均会记录操作阶段和结果。接口支持时附带 `http_status`、`remote_code` 和 `request_id`，便于对照服务商侧的操作审计。腾讯云即使返回 HTTP 200 也可能在业务响应中返回错误。记录名称和托管域名会出现在日志里，请按需限制日志访问。程序不会主动输出凭据、签名、挑战 TXT 值、私钥、原始请求或完整响应。

旧版 0.6.0 的 `last_error` 只保留最近一次公开摘要，升级后无法恢复被丢弃的原始错误。若状态仍为 `failed`，可按当前重试策略用 `next_attempt - interval '6 hours'` 推算最近失败时间，对照 DNS 服务商的操作记录。

## 本地验证

`go test ./internal/certissuer ./internal/nodelink ./internal/console` 使用本地 ACME 模拟服务、DNS 请求替身、gRPC 流和临时 TLS 证书，无需真实域名或 DNS 凭据。使用专用的空白 PostgreSQL 测试库，迁移至 40 后将 `GATEWAY_STORE_TEST_DATABASE_URL` 指向受限运行角色的连接串，设置 `GATEWAY_TEST_SINGLE_ADMIN=1`，再执行 `go test -count=1 -run 'TestPKI|TestCertificate' -v ./internal/store ./internal/console`。确认 `TestPKIStore` 实际运行，覆盖数据库加密、授权撤销、导入补链、真实双向 TLS 握手和只读证书限制。测试会创建临时身份并设置该库的证书密钥校验值，勿在现用库或有活动控制面的库中执行。
