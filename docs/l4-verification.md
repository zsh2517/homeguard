# HomeGuard 0.13.0 本地验收记录

本轮用隔离数据库、临时签发材料和回环监听检查[四层网关](l4-gateway.md)与[证书管理](certificates.md)。下表中的结果来自本地运行。自动化测试、浏览器操作和独立进程之间的实测分别标注。未向生产站点或公开证书机构发送测试流量。

## 环境和结果

| 范围 | 实际执行与结果 |
| --- | --- |
| Linux amd64 | WSL，Go 1.27.5-X:nodwarf5。`CGO_ENABLED=0 GOEXPERIMENT=runtimesecret` 下模块验证、vet、19 个包的测试、裁剪路径构建、升级夹具及三个测试二进制通过 |
| 数据库 | PostgreSQL 18.7，临时集群仅监听专用 Unix socket。执行仓库 CI 中的 PostgreSQL 脚本，替换本地连接地址、数据库名，复跑时复用已创建的测试角色。独立迁移角色和带空格、双引号的受限运行角色。1 个迁移测试、41 个存储测试、38 个网关集成测试通过，均为顶层计数，无跳过 |
| 竞态 | Linux `CGO_ENABLED=1 go test -race -count=1 ./...` 通过。另建专库，按 CI 初始化单管理员，以受限角色实际运行 41 个存储测试的竞态版，全部通过。普通无数据库命令会跳过依赖数据库的用例，数据库结果来自单独运行 |
| 网络复跑 | Linux `go test -count=3 -v ./internal/l4 ./internal/nodelink .` 通过，包含三次 IPv6 先发测试。该命令未设置迁移连接串，`TestPrivateAccessMigration` 在上述专用数据库步骤另行运行 |
| Windows amd64 | Go 1.27.4，vet 与构建通过。原生全仓测试数轮出现回环端口占用 `WSAEADDRINUSE`，失败涉及不同本机套接字。分开执行 `internal/l4` 的 18 个顶层测试均通过，其中一次有端口冲突后重试。未将 Windows 整套计为通过，未更改主机端口设置 |
| 控制台 | Node.js 24.2.0 的脚本语法检查、8 项链路模型测试、2 项文件读取测试、jsdom 26.1.0 联动检查通过。Tailwind 3.4.17 重建后与入库 CSS 逐字节一致。内置浏览器实测见下表 |
| 版本互通 | 从 `5fccb6c` 单独构建 0.12.0，搭建 38 版数据库，旧中心与新旧节点分别运行。迁移到 40 后，新中心再与新旧节点分别运行。四种组合的主入口、别名、默认禁止缓存、HTTP 回退均通过。旧节点未被记录为支持四层能力 |

## 22 项场景

| 序号 | 场景 | 已核对的行为与复现入口 |
| --- | --- | --- |
| 1 | 旧配置升级 | 旧配置省略三个扩展字段。版本互通实测和 `TestNodeFallback`、`TestSiteCachePolicy`、`TestSeparateGatewayLoginAndRevocation` 覆盖原有网站、登录、撤权与回退。数据库预置主域名、别名、节点关系、HTTP/TLS 回退、PROXY v2、泛域授权和待切换记录，38 → 40 → 38 保留 |
| 2 | 仅 HTTP 扩展 | 本地进程仅开启 HTTP 扩展，原端口处理普通网站、原样转交 SOCKS5 问候和 TLS 卸载后双向 TLS 回源，专用 HTTPS 仍由旧入口处理。`TestL4SharedNodeAndWebsiteRoutes` 另测共享控制面、HTTPS 和 HTTP/2 |
| 3 | 仅 HTTPS 扩展 | `TestL4HTTPSOnlyExtensionAndLegacyFallback` 同端口验证原样字节、明文 HTTP、网站 HTTPS 与旧 TLS 透传，HTTP 原入口不变 |
| 4 | 端口边界 | `TestPolicyBoundaries` 校验闭区间、非法值、交叠及保留端口。实机授权 `8080,8081,8800-8899`，四个边界端口连接成功，8799、8801、8900 仍可被测试程序绑定。浏览器拒绝未授权的 19476 |
| 5 | IPv6 先发 | 在 `[::1]:8800` 直转到 `[::1]:19497`，客户端未发数据即收到欢迎信息。`TestEngineIPv6DirectServerFirst` 核对双向原始字节 |
| 6 | 同端口多服务 | `TestEngineTLSOrderedRouting` 用两个真实 TLS 上游按 SNI、mqtt、缺失 ALPN 和自定义标识分流，核对协商结果、应答内容与各端连接数。网站权限另由管理器集成测试覆盖 |
| 7 | 分片 | `TestEngineFirstBytesAndHalfClose` 拆分固定前缀和 SOCKS5。`splitHello` 将 ClientHello 分到多个 TLS 记录，并拆分记录头。回源字节和次数与预期一致 |
| 8 | 卸载后再次分流 | `TestEngineDecryptOnce`、`TestL4NegotiatedProtocolHandoff` 验证本分支未知、静默、网站、MQTT 和协议冲突。协商 MQTT 时 HTTP 外观的数据仍按 MQTT 转交。HTTP/1.1 与 HTTP/2 协商不一致时返回 400 |
| 9 | 零业务字节 | `TestEngineEmptyAfterProxy` 验证只有 PROXY 头时限时等待后连接先发上游。`TestEngineAbsentALPNServerFirst` 另测已匹配缺失 ALPN 的规则可直接连接 |
| 10 | 未知协议 | `TestEngineFirstBytesAndHalfClose` 分别向两个独立上游核对未知字节、零字节和未指定独立零字节回退的行为 |
| 11 | 无 SNI 与异常 TLS | `TestEngineTLSOrderedRouting`、`TestEngineRejectsMalformedTLS` 证明缺失域名、有域名但未命中各自分流，残缺、非法或过长握手未触达回退上游 |
| 12 | 网站已接管后失败 | `TestL4HTTPSOnlyExtensionAndLegacyFallback`、`TestL4SharedNodeAndWebsiteRoutes` 验证证书缺失、访问受限、Host 错配、上游停服和 502，检查回退连接次数 |
| 13 | 出站 TLS 和客户端身份 | `TestEngineUpstreamTLSAndClientIdentity` 与真实双向 TLS 实测覆盖自签信任、错误根、错误及缺失客户端身份、单目标忽略校验及其他目标继续验证。结合直转、透传与卸载测试覆盖全部五种回源组合 |
| 14 | 双向 PROXY | `TestEngineProxyHeaders`、`TestEngineEmptyAfterProxy`、`TestProxyV1BeforeTLS` 检查可信来源、非可信直连、自动识别、v1 / v2 字节顺序、TLS 前写头及无重复头 |
| 15 | 图、列表、特征 | 内置浏览器新建十六进制 `48 47 31` 特征和 SNI 规则，按域名筛选、定位回图。重连后列表仍指向正确端口、子层和顺序。模拟页面另测暂停项默认保留及显式清理 |
| 16 | 本地授权 | `TestL4NodePublication`、`TestL4SnapshotValidationAndWithdrawal`、管理器测试覆盖越权下发、占用端口、过期租约和回执。实机收窄授权后 19474 连接失败，原 19472/19473 仍可连接，恢复后配置顺序和流量恢复 |
| 17 | 同网站多端口 | `TestL4SharedNodeAndWebsiteRoutes` 同时使用主入口和扩展入口且只分配一次网站。`TestSeparateNodeRoles`、`TestCertificateLifecycle`、`TestPKIStore` 核对跨节点隔离和泛域撤权 |
| 18 | 同域名交换优先级 | 浏览器配置 `lab.homeguard.test` 加候选 `mqtt`。透传优先时上游收到一次 `PING`，`h2` 未进入该上游。网站优先时收到 TLS 协议协商失败，MQTT 上游零连接。调回后透传恢复，刷新、重启和重新下发保留顺序 |
| 19 | 等待或继续 | `TestEngineFirstBytesAndHalfClose` 中 `AB` 等待后续字节，`ABCD` 命中长规则，`ABCZ` 交给短规则且数据完整。`TestRelayHalfCloseIdleTimeout`、`TestEngineCancelDuringHalfClose` 另查 FIN 后持续响应、阻塞、取消和超时。`TestEngineRefusesLocalLoopsBeforeDial` 查回源环路 |
| 20 | 导入与补链 | 浏览器用 PEM 录入独立自签信任证书和无私钥中间 CA。中间 CA 起初显示缺少上级，补入公开根后识别两张，仍未自动信任。`TestPKIValidateAndComplete`、`TestPKIStore` 验证多级链、同名不同签名、错误密钥、过期证书以及握手真正发送的中间证书 |
| 21 | 根 CA 直签 | 浏览器创建默认根、签发客户端与服务器证书、查看四类链，引用后核对显式信任。移除 `https_listen` 后独立端口仍成功卸载并回源。`TestPKIStore`、`TestL4NodePublication` 核对 AES、签名私钥隔离、用途约束及实际下发 |
| 22 | 多请求回归 | `TestL4SharedNodeAndWebsiteRoutes` 在长连接更新授权、切换目标并核对 HTTP/2、XFF 和缓存。`TestControlSite`、`TestCertificateStreamAndHTTP01`、`TestNodeFallback`、`TestSiteLoginBehindTLSProxy` 等核对控制入口、挑战、登录及原网站行为 |

## 复现

先在 Linux 源码根目录执行下列命令。数据库步骤使用独占的可丢弃测试库，并按 [.gitlab-ci.yml](../.gitlab-ci.yml) 的 `go` 和 `postgres` 两个任务准备二进制、迁移角色、运行角色及初始管理员。脚本会回退数据库和创建测试凭据，不能指向实际部署。不要用未配置数据库环境的 `go test` 判断迁移和网关集成是否通过。

```sh
go mod verify
CGO_ENABLED=0 GOEXPERIMENT=runtimesecret go vet ./...
CGO_ENABLED=0 GOEXPERIMENT=runtimesecret go test -count=1 ./...
CGO_ENABLED=0 GOEXPERIMENT=runtimesecret go build -trimpath -o gateway .
CGO_ENABLED=1 go test -race -count=1 ./...
node --test internal/console/testdata/*.test.cjs
npx --yes --package=jsdom@26.1.0 -c "node internal/console/testdata/l4-dom-smoke.cjs"
```

本地 PostgreSQL 复跑使用独立数据库，已初始化同名角色时跳过重复创建角色。另一次空库竞态验证初次遗漏创建管理员，五项测试因缺少启用的管理员失败。按 CI 用 `bootstrap-admin` 初始化后全量复跑通过。隐私回归发现普通能力报告不应包含监听地址，已将监听授权拆到管理员配置字段。PostgreSQL 18 删除仍被引用证书时的限制错误也已纳入处理并复测。

**未验证的范围**　未触发远端 GitLab 流水线、发布或部署。Linux 主机、Go 补丁版本与 CI 容器有差异。ACME 与 DNS 采用本地替身，未向公网申请证书。MQTT 和 SOCKS5 测试以网关实际转交的握手和业务字节为界。浏览器系统文件选择器未能完成自动交互，实际导入与补链走同页 PEM 文本框，文件选择后的脚本另用 Node File 对象测试。
