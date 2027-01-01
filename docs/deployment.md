# HomeGuard 正式部署

本指南使用 Linux 二进制和 systemd，将 HomeGuard 安装在 `/opt/homeguard`。控制面连接 PostgreSQL，网关主动连接控制面。数据库可以使用已有 PostgreSQL 服务或托管实例。建库和导入可以从任何能连接数据库的管理机执行。

## 1. 确定部署地址

先确定下表中的地址、库名和账号名。后续命令和 SQL 中的 `homeguard`、`hg_schema` 和 `hg_service` 均为示例，请统一替换为实际名称。

| 参数 | 示例值 | 供谁使用 |
| --- | --- | --- |
| 数据库主机和端口 | `db.example.net:5432` | 管理机、控制面通过 TCP 连接；主机名须与数据库证书匹配 |
| 业务数据库 | `homeguard` | 运行和迁移使用同一个专用库，表建在 `public` |
| 迁移账号、运行账号 | `hg_schema`、`hg_service` | 由 DBA 命名，分别负责建表授权和控制面日常读写 |
| DBA 登录名、维护库 | `platform_dba`、`postgres` | 向数据库提供方取得；维护库是首次建业务库时连接的已有数据库 |
| 数据库 CA 文件 | `/opt/homeguard/db-ca.pem` | 管理机和控制面分别保存数据库提供方的 CA 证书，并允许对应的客户端读取 |
| 控制面监听地址 | `10.20.0.10:18447` | 填控制面主机拥有的地址和端口，供前置代理连接 |
| 控制面公共地址 | `https://id.example.net` | 浏览器、Passkey 和 OIDC 客户端使用的固定地址，DNS 指向控制面前置代理 |
| 网关连接控制面的地址 | `https://id.example.net` | 从网关所在网络可访问，支持 gRPC 双向流 |
| 网关监听地址 | `10.30.0.20:18448` | 填网关主机拥有的地址和端口，供站点客户端或站点前置代理连接 |
| 示例站点入口、上游 | `http://nas.home.arpa:18448` → `http://nas.internal:8080` | 入口域名解析到所分配的网关或其前置代理，上游从网关所在网络访问 |

在数据库的网络访问规则中允许管理机和控制面连接。仅运行网关的主机需要能访问控制面和本站点的上游，无需数据库账号。首次部署顺序为准备数据库、导入结构、创建管理员、启动控制面，然后注册并启动网关。

## 2. 安装二进制

控制面和网关使用同一个可执行文件，包含管理页面、静态资源和 SQL 迁移。Linux x86-64 主机可从 GitLab 的 `package-linux-amd64` 作业下载 ZIP，解压一次后进入 `dist/` 目录。也可以从 GitLab Release 直接下载 `homeguard` 和 `SHA256SUMS`，放在同一目录。安装前在该目录校验程序。

```bash
sha256sum -c SHA256SUMS
```

也可以在构建机上使用 Go 1.27.4，从仓库根目录编译。

```bash
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o build/homeguard .
```

自行编译 ARM64 版本时将 `GOARCH` 改为 `arm64`。把对应二进制传到目标主机，然后从含有 `homeguard` 可执行文件的目录创建服务用户并安装程序。主机安装和 systemd 管理命令以 root 身份执行。

```bash
id -u homeguard >/dev/null 2>&1 ||
  useradd --system --user-group --home-dir /opt/homeguard --no-create-home \
    --shell /usr/sbin/nologin homeguard
install -d -o root -g homeguard -m 0750 /opt/homeguard
install -o root -g root -m 0755 ./homeguard /opt/homeguard/homeguard
```

| 路径 | 所属与权限 | 用途 |
| --- | --- | --- |
| `/opt/homeguard/homeguard` | `root:root 0755` | 两种角色共用的可执行文件 |
| `/opt/homeguard/homeguard.toml` | `root:homeguard 0640` | 服务启动时读取的配置 |
| `/opt/homeguard/homeguard.env` | `root:root 0600` | systemd 读取的本机运行凭据 |
| `/opt/homeguard/migration.env` | `root:root 0600` | 仅执行迁移的管理机保存的凭据 |

## 3. 准备数据库账号和空库

以下示例适用于 PostgreSQL 18，与项目 CI 使用的版本一致。在管理机安装对应主版本的 PostgreSQL 客户端工具。SQL 代码块可以直接在数据库管理工具中执行，也可以在 `psql` 中粘贴。每一组 SQL 前都注明了连接身份和目标库。

| 身份 | 准备方式 | 用途 |
| --- | --- | --- |
| 数据库管理员，示例 `platform_dba` | 使用已有管理账号或托管平台控制台 | 一次性创建登录角色和数据库，并能将数据库所有权授予迁移账号 |
| 迁移账号，示例 `hg_schema` | 创建独立登录角色，作为业务库所有者 | 导入结构、升级、备份与恢复。可改名，须同步调整以下命令和连接串 |
| 运行账号，示例 `hg_service` | 创建独立登录角色，授予业务库连接和架构使用权限 | 控制面日常读写及创建首个管理员。迁移按部署指定的角色授予表、列和序列权限 |

**连接数据库。** 使用图形工具时填写主机、端口、数据库、登录名和 TLS 参数。使用命令行时，在管理机的 Bash 中设置以下连接参数，后续 `psql`、`pg_dump` 和 `pg_restore` 均会使用它们。不同终端分别设置一次。

```bash
export PGHOST=db.example.net
export PGPORT=5432
export PGDATABASE=homeguard
export PGSSLMODE=verify-full
export PGSSLROOTCERT=/opt/homeguard/db-ca.pem
export DB_ADMIN=platform_dba
export DB_MAINT_DB=postgres
psql -X -v ON_ERROR_STOP=1 -U "$DB_ADMIN" -d "$DB_MAINT_DB"
```

**以 DBA 连接维护库，创建两个登录角色。** 在数据库管理工具或托管控制台中分别设置强密码。在 `psql` 中可使用下方两个 `\password` 命令按提示设置，密码无需出现在 SQL 文本或命令行参数中。

```sql
CREATE ROLE hg_schema LOGIN;
CREATE ROLE hg_service LOGIN;
```

```text
\password hg_schema
\password hg_service
```

**仍以 DBA 连接维护库，单独执行建库语句。** 开启自动提交，`CREATE DATABASE` 必须在事务外执行。执行账号需要建库权限，并能 `SET ROLE hg_schema` 以便指定所有者。若普通 DBA 刚创建了迁移角色且尚无切换权限，可在 PostgreSQL 18 执行下面的角色授权，将 `platform_dba` 替换为实际管理账号。

```sql
GRANT hg_schema TO platform_dba WITH SET TRUE, INHERIT FALSE;
```

如果托管平台代建数据库，通过其控制台设置所有者为迁移账号即可。已有两个角色和空库时，直接进入下一步授权。

```sql
CREATE DATABASE homeguard OWNER hg_schema;
```

**切换到迁移账号，连接刚创建的业务库。** `psql` 用户可以用 `\q` 退出前一连接，再从同一终端执行以下命令。

```bash
psql -X -v ON_ERROR_STOP=1 -U hg_schema -d "$PGDATABASE"
```

执行以下 SQL。使用其他库名时，同步替换两条数据库授权语句中的 `homeguard`。新建 PostgreSQL 18 数据库的 `public` 架构由数据库所有者管理；对于已有的空库，请 DBA 确认迁移账号可以在 `public` 中建表并授予架构使用权。

```sql
REVOKE ALL ON DATABASE homeguard FROM PUBLIC;
GRANT CONNECT ON DATABASE homeguard TO hg_service;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO hg_service;
```

## 4. 导入表结构并创建首个管理员

**配置两条连接串。** 在控制面主机的 `/opt/homeguard/homeguard.env` 填写运行连接串。在执行迁移的管理机安装相同版本的二进制，并在 `/opt/homeguard/migration.env` 填写迁移连接串。两台可以是同一主机。按安装路径表设置文件权限，再写入凭据。替换示例中的地址、库名、CA 路径和两个密码。连接串使用完整值，用户名和密码中的 `@`、`/`、`%` 等保留字符须作 URL 百分号编码。保留包住连接串的单引号，以便 systemd 和 Bash 均能读取。

`/opt/homeguard/homeguard.env`，控制面运行时使用：

```dotenv
DATABASE_URL='postgresql://hg_service:RUNTIME_PASSWORD@db.example.net:5432/homeguard?sslmode=verify-full&sslrootcert=/opt/homeguard/db-ca.pem'
```

`/opt/homeguard/migration.env` 供管理机使用。`MIGRATION_RUNTIME_ROLE` 填运行账号的实际名称，保留大小写，值中无需 SQL 标识符的外围双引号。管理机只需知道运行账号名称。若同一环境已经设置 `DATABASE_URL`，也可以省略这一项，由迁移器读取运行连接串中的用户名。目标数据库始终由 `MIGRATION_DATABASE_URL` 选定。

```dotenv
MIGRATION_DATABASE_URL='postgresql://hg_schema:MIGRATOR_PASSWORD@db.example.net:5432/homeguard?sslmode=verify-full&sslrootcert=/opt/homeguard/db-ca.pem'
MIGRATION_RUNTIME_ROLE='hg_service'
```

已有安装如果只配置了迁移连接串，迁移器可以沿用 `public.users` 上唯一直接持有 SELECT、INSERT 和 UPDATE 权限的非所有者角色。初次安装或有多个候选角色时，须通过上述任一方式指定。若服务登录账号通过成员关系继承已有业务权限，`MIGRATION_RUNTIME_ROLE` 应填写直接持有授权的角色，`DATABASE_URL` 填实际登录账号。

**全新安装**使用二进制内嵌的 SQL 迁移导入表结构。在管理机执行，确认三条命令均成功。空库首次查询显示 `version=none dirty=false`。本版本导入后应显示 `version=41 dirty=false`。已有 HomeGuard 备份时，先按文末的恢复步骤导入备份。已有部署请阅读[四层日志升级说明](l4-logs.md#升级与回退)和[四层网关与证书升级说明](l4-gateway.md#升级与回退)。

```bash
(
  set -ea
  . /opt/homeguard/migration.env
  /opt/homeguard/homeguard migrate status
  /opt/homeguard/homeguard migrate up
  /opt/homeguard/homeguard migrate status
)
```

迁移成功后，运行账号获得业务所需权限和 `public.schema_migrations` 的读取权限。

**以运行账号连接同一个业务库，检查结果。** 命令行登录命令为 `psql -X -U hg_service -d "$PGDATABASE"`。结果应显示目标库名、`hg_service`、目标版本及 `dirty = f`。运行账号应与迁移账号独立；启动检查会拒绝超级用户、可控制 `public` 架构或可写版本表的账号。

```sql
SELECT current_database(), current_user, version, dirty
FROM public.schema_migrations;
```

**仅在全新安装时创建管理员。** 在控制面主机运行，按提示输入 8–72 字节的初始密码。该命令只在用户表为空时创建账号。

```bash
(
  set -ea
  . /opt/homeguard/homeguard.env
  read -rs -p '首个管理员 admin 的密码：' GATEWAY_BOOTSTRAP_PASSWORD
  printf '\n'
  export GATEWAY_BOOTSTRAP_PASSWORD
  /opt/homeguard/homeguard bootstrap-admin admin
)
```

## 5. 配置并启动控制面

在控制面主机编辑 `/opt/homeguard/homeguard.toml`。以下 TOML 只启动控制面。`listen` 填服务实际绑定的本机地址，`public_url` 填用户访问的完整来源，包括协议和非默认端口。

```toml
[control]
listen = "10.20.0.10:18447"
public_url = "https://id.example.net"
```

主节点可直接[用 SELF 网关承载控制面](control-site.md)，由 HomeGuard 处理 80 和 443。若使用前置代理，则将控制面域名解析到代理，由代理提供 HTTPS。以下示例把 Caddy 站点块加入现有 Caddyfile。公网 443 同时承载普通页面和节点 gRPC，后者通过 HTTP/2 明文（h2c）转发到 HomeGuard。代理应能连到示例中的私网监听地址。

```caddyfile
id.example.net {
    @nodes path /homeguard.node.v1.Control/*
    reverse_proxy @nodes h2c://10.20.0.10:18447
    reverse_proxy 10.20.0.10:18447
}
```

```bash
caddy validate --config /etc/caddy/Caddyfile && systemctl reload caddy
```

使用 nginx 时，节点路径使用 `grpc_pass grpc://10.20.0.10:18447`，普通页面使用 `proxy_pass`；代理需支持客户端 HTTP/2 和长时间双向流。使用私有 CA 签发控制面 HTTPS 证书时，将该 CA 加入网关主机信任库。如需记录原始客户端 IP，在「系统管理 → 前置代理」中填写实际代理地址和请求头。[Caddy 反向代理文档](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

### 安装 systemd 单元

在每台运行 HomeGuard 的主机将下列内容保存为 `/etc/systemd/system/homeguard.service`。先在控制面主机启动，远端主机在下一节填写网关配置后再启动。

```ini
[Unit]
Description=HomeGuard
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=homeguard
Group=homeguard
WorkingDirectory=/opt/homeguard
Environment=GATEWAY_CONFIG=/opt/homeguard/homeguard.toml
EnvironmentFile=/opt/homeguard/homeguard.env
ExecStart=/opt/homeguard/homeguard serve
Restart=on-failure
RestartSec=3s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload
systemctl enable --now homeguard.service
systemctl status homeguard.service --no-pager
```

配置或 Token 变更后执行 `systemctl restart homeguard`。使用 `journalctl -u homeguard -n 50 --no-pager` 查看启动与连接日志。[systemd 服务执行环境](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)

### 从节点管理重启或升级

HomeGuard 0.2.0 起，「节点管理」显示控制面版本和各在线网关的版本。管理员可以重启控制面，或向本机允许单独重启的在线网关发送重启请求。由 systemd 运行时，保留 `Restart=on-failure`，服务收到重启请求后会退出，并由 systemd 启动。

需要启用网页更新的主机，使用专用可写的二进制目录。下面的准备命令以 root 执行，原配置和凭据继续放在 `/opt/homeguard`。

```bash
install -d -o homeguard -g homeguard -m 0750 /opt/homeguard/bin
install -o homeguard -g homeguard -m 0755 ./homeguard /opt/homeguard/bin/homeguard
systemctl edit homeguard.service
```

在 systemd 编辑器中保存以下配置，再重启服务使设置生效。

```ini
[Service]
ExecStart=
ExecStart=/opt/homeguard/bin/homeguard serve
ReadWritePaths=/opt/homeguard/bin
```

- **控制面更新。** 网页更新仅适用于无需迁移数据库的版本。从 0.13.0 升级到 0.14.0 时，请按[版本 41 迁移指南](l4-logs.md#升级与回退)停服、备份并手动升级。新旧控制面要求不同的数据库版本，不能同时连接同一业务库。升级后请刷新所有已打开的管理页面。
- **节点回退。** 需要处理未匹配的域名时，请先升级所用网关，再点击该节点的「设置」并找到「流量回退」。HTTP 和 HTTPS 可以分别启用，HTTPS 透传需要网关本机监听原始 TLS 连接。详见[配置和转发规则](node-fallback.md)。

- **可选的四层网关。** 只使用网站时保留现有网关配置。扩展内置端口或授权额外端口需先改节点本机 TOML 并重启，再按[节点链路指南](l4-gateway.md)在控制面配置。按实际对外提供的服务设置防火墙。
- **证书托管。** 保留现有前置 TLS 或按[证书管理指南](certificates.md)配置 `control.certificate_aes_key`、`control.acme_staging` 和 `gateway.https_listen`。先升级入口网关，再启用强制 HTTPS。使用 HTTP-01 时要让所有域名的公网 80 端口将挑战路径转发至网关。
- 无需迁移时，通过 SFTP 或 SCP 将新二进制上传至页面显示的路径。本例为 `/opt/homeguard/bin/homeguard.next`。先完成上传，再从同目录重命名到此文件名。刷新「节点管理」，将页面显示的待更新程序 SHA-256 与本地二进制核对，再选择「更新并重启」。正常重启会直接启动当前程序。更新成功后，原二进制保留为 `homeguard.previous`。
- **远端网关更新。** 在每台允许更新的网关的 `homeguard.toml` 中加上以下配置并重启。保持网关与控制面之间的 HTTPS 连接，或在同一台机器使用 HTTP 回环地址。管理员在「节点管理」点击该网关的「更新」。网关接收当前控制面正在运行的二进制，校验平台和 SHA-256，替换后自动重启。运行相同或更高版本的网关会显示禁用的「更新」。控制面与网关需要同一操作系统和 CPU 架构。

```toml
[app]
allowUpgrade = true
allowRestart = false
```

以上配置允许安装新版程序并自动重启，同时禁止单独重启。`allowRestart` 是 0.5.0 新增字段，请在网关程序升级后再添加。旧配置省略它时仍允许单独重启。详见[节点权限与上报](node-permissions.md)。

0.1.0 的网关需要先手动替换为 0.2.0 并完成上述初始化，之后可以从网页升级。主节点和网关的配置文件可由原版本直接沿用。正式 Linux 构建支持 `homeguard version` 查看版本。

## 6. 注册网关并分配站点

### 用节点安装脚本

在控制面的「节点管理」创建节点后，可以直接复制默认安装命令，也可以打开「安装脚本」调整配置。已有节点可从「设置」的「部署与凭据」分区生成安装脚本、查看或复制节点 Token。默认使用 Curl + Bash 和 sudo，下载当前控制面运行的 Linux 程序，写入节点配置并启动 systemd 服务。页面可以调整安装目录、监听地址、sudo、运行账号、远程更新和单独重启权限。两种远程维护操作默认关闭，需在本机执行安装命令才会生效。安装脚本遇到内容不同的现有配置会停止。运行账号默认是专用的 `homeguard`，也可以指定已有账号或选择 root。已经使用 root 登录时可以取消 sudo。

只下载程序时可跳过配置和启动。需要即时运行时可选前台、tmux 或 screen。已有程序时可仅安装服务，服务管理支持 systemd 和 OpenRC（`/etc/init.d`）。使用 heredoc 时可以把完整脚本直接复制到终端。脚本含该节点的 Token，请仅在目标网关主机执行。安装使用节点 Token 从控制面获取当前二进制，并核对传输中的 SHA-256。公网控制面使用 HTTPS。

### 手动配置

1. 用首个管理员登录控制面，在「节点管理」为网关创建节点，复制生成的 Token。每台网关使用各自的 Token，同一身份只接受一个活动连接。
2. 在网关主机安装二进制，填写下列两个文件。将 `listen` 换成本机入口地址，把 `control_url` 换成网关能访问的控制面地址。浏览器仍需能访问控制面的 `public_url` 以完成登录。
3. 安装并启动上一节的 systemd 单元。在「节点管理」确认节点显示「在线」。
4. 在「网站管理」创建站点并勾选能访问该上游的网关。将站点入口域名解析到所选网关或其前置代理。

网关的 `/opt/homeguard/homeguard.env`：

```dotenv
HOMEGUARD_NODE_TOKEN='REPLACE_WITH_NODE_TOKEN'
```

网关的 `/opt/homeguard/homeguard.toml`：

```toml
[app]
allowUpgrade = false
allowRestart = false

[gateway]
enabled = true
listen = "10.30.0.20:18448"
control_url = "https://id.example.net"
control_token = "${HOMEGUARD_NODE_TOKEN}"
```

直连示例中的入口为 `http://nas.home.arpa:18448`，上游为 `http://nas.internal:8080`。如果浏览器通过 Caddy 的 HTTPS 域名访问，在「网站管理」将对应的主入口或附加入口填写为浏览器地址，例如 `https://nas.example.net`。Caddy 在 443 端口终止 TLS，再通过 HTTP 转发到 `10.30.0.20:18448`。登记的入口同时决定 OIDC 回调地址和登录 Cookie 的 Secure 属性，上游协议可以单独选择。

### 为节点导出前置网关配置

在「节点管理」点击目标节点行的「设置」，从「部署与凭据」打开「导出前置网关配置」。首次打开会勾选分配给该节点的全部站点，可按需取消勾选。每个勾选站点的主域名和别名一同导出。将代理目标填为 **Nginx 或 Caddy 能访问的 HomeGuard 数据面地址**。本例代理目标为 `10.30.0.20:18448`。

| 前置代理 | 证书方式 | HTTP 入口可选行为 |
| --- | --- | --- |
| Nginx | 仅 HTTP | 直接代理 |
| Nginx | 指定证书和私钥 | 直接代理或 301 到 HTTPS |
| Caddy | 仅 HTTP | 直接代理 |
| Caddy | 自动 HTTPS | 直接代理或 301 到 HTTPS |
| Caddy | 指定证书和私钥 | 301 到 HTTPS |

使用指定证书时，在路径框中填一个绝对目录，程序会拼接 `fullchain.pem` 和 `privkey.pem`。文件名不同时分两行填写绝对路径，第一行为证书链，第二行为私钥。预览或下载的配置会在每个站点块写出完整路径，可逐站修改。301 预设会保留原域名、路径和查询参数。[Caddy redir 文档](https://caddyserver.com/docs/caddyfile/directives/redir)

Nginx 下载文件放入 `/etc/nginx/sites-available/`。使用 Debian 风格目录时，将它链接到 `/etc/nginx/sites-enabled/`，执行 `nginx -t` 成功后再重载。Caddy 下载文件放入 `/etc/caddy/vhost/`，在主 Caddyfile 的站点块外加入下面一行，执行 `caddy validate --config /etc/caddy/Caddyfile` 后重载。

```caddyfile
import /etc/caddy/vhost/*.caddy
```

导出使用标准前置端口 80 和 443。原来登记为 HTTP 的站点切换到 HTTPS 时，先升级控制面和承载该站点的网关，再编辑对应的入口地址并保存。独立密码验证成功后，正常响应为 `303 See Other`，浏览器会携带站点会话 Cookie，按 `Location` 中的站内路径返回原页面。

### 可选：控制面主机同时运行网关

将两段配置放进同一份 TOML。在该机的 `homeguard.env` 增加 `HOMEGUARD_SELF_TOKEN`，值取自密码管理器生成的高强度随机 Token。`control.self_token` 和 `gateway.control_token` 引用同一值，网关按正常 gRPC 流程注册。节点 1 由控制面保留，其 Token 以配置为准。只运行控制面时可以省略 `self_token`。

```toml
[control]
listen = "10.20.0.10:18447"
public_url = "https://id.example.net"
self_token = "${HOMEGUARD_SELF_TOKEN}"

[gateway]
listen = "10.20.0.10:18448"
control_url = "https://id.example.net"
control_token = "${HOMEGUARD_SELF_TOKEN}"
```

如需共用一个监听器，将两段 `listen` 填为同一个地址和端口。上述默认配置按 Host 分流，控制域名进入控制面，其余域名按网关的站点分配处理。使用 `control.access_in_gateway = true` 时，建议采用[独立管理端口和内置控制面站点](control-site.md)，保留应急入口。

## 7. 验收

**控制面与登录。** 在能访问公共域名的机器执行下面的命令。健康检查应返回 200，发现文档的 `issuer` 应等于 `public_url`。在浏览器打开同一个地址，验证管理员可以登录并看到节点列表。

```bash
CONTROL_PUBLIC_URL=https://id.example.net
curl -fsS -o /dev/null -w '%{http_code}\n' "$CONTROL_PUBLIC_URL/healthz"
curl -fsS "$CONTROL_PUBLIC_URL/.well-known/openid-configuration" | jq -r .issuer
```

**网关与站点。** 从能够访问网关入口的机器执行。节点在线并取得配置后，未分配的域名默认返回 404。如果已启用 HTTP 回退，请确认请求抵达该节点配置的回退上游。已分配的站点应返回上游内容或登录提示。在实际入口用浏览器完成一次登录，核对授权与回源。

```bash
GATEWAY_ADDR=10.30.0.20:18448
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Host: unassigned.invalid' "http://$GATEWAY_ADDR/"
curl --noproxy '*' -i http://nas.home.arpa:18448/
```

若返回 503，检查节点在线状态、Token、控制面证书和代理的 HTTP/2 转发。节点首次取得配置前，或与控制面断开超过 15 秒租期后，会暂停接收站点请求。若节点在线且已分配站点返回 404，核对站点是否启用、域名和节点分配是否正确。

## 8. 备份、导入已有数据和升级

**备份。** 升级前，在维护窗口停止网关和控制面的 `homeguard` 服务。分别保存各主机的二进制、TOML 和凭据文件。在管理机按第 3 节设置源库连接参数，用迁移账号导出完整的自定义格式归档。该归档包含用户、OIDC 密钥和节点记录，应与配置凭据一样限制读取权限。

```bash
umask 077
BACKUP_FILE="homeguard-$(date -u +%Y%m%dT%H%M%SZ).dump"
pg_dump -Fc -U hg_schema -d "$PGDATABASE" -f "$BACKUP_FILE"
pg_restore --list "$BACKUP_FILE"
```

**升级。** 安装新版本二进制，在管理机按第 4 节执行新版本的 `migrate status`、`migrate up` 和迁移后的版本及权限检查。确认 `dirty=false` 且版本与目标版本匹配，再依次启动控制面和网关，按第 7 节验收。若显示 `dirty=true`，先保留数据库现场并排查失败的迁移。

**已有库更改账号名称。** 只调整连接地址或库名时，保留原角色和对象授权即可。如果还要改运行账号名，由 DBA 在维护窗口重命名原 PostgreSQL 角色，并按数据库认证方式重新设置密码。角色重命名对整个 PostgreSQL 集群生效，并保留该角色已有的表、列和序列授权。同步更新 `DATABASE_URL` 中的用户名及 `MIGRATION_RUNTIME_ROLE`，再执行 `migrate up` 和权限检查。新建一个同名用途的账号需要另外处理已有对象的授权。

**从备份导入或回退。** 使用与备份匹配的 HomeGuard 版本和全新空库。将管理机的 `PGHOST`、`PGPORT` 和 `PGSSLROOTCERT` 指向目标 PostgreSQL 服务，并确认两个角色已存在。以下示例恢复到 `homeguard_restore`，保留原库供核对。目标是新集群时，先按第 3 节创建角色并设置密码。归档中的授权引用源库运行角色的名称，请在恢复前创建同名角色。

1. 以 DBA 连接**目标集群的维护库**，开启自动提交，创建空库。

   ```sql
   CREATE DATABASE homeguard_restore OWNER hg_schema TEMPLATE template0;
   ```

2. 以迁移账号连接新库 `homeguard_restore`，设置数据库和架构权限。

   ```sql
   REVOKE ALL ON DATABASE homeguard_restore FROM PUBLIC;
   GRANT CONNECT ON DATABASE homeguard_restore TO hg_service;
   REVOKE ALL ON SCHEMA public FROM PUBLIC;
   GRANT USAGE ON SCHEMA public TO hg_service;
   ```

3. 在管理机将 `BACKUP_FILE` 设为实际备份路径，用迁移账号导入归档。`--no-owner` 使恢复的业务对象归当前迁移账号所有；保留归档内的对象授权，使运行账号获得原有的表和序列权限。任一 SQL 出错则整次导入回滚。

   ```bash
   export PGDATABASE=homeguard_restore
   pg_restore --dbname="$PGDATABASE" --username=hg_schema \
     --no-owner --single-transaction --exit-on-error "$BACKUP_FILE"
   ```

4. 分别更新控制面的 `DATABASE_URL` 和管理机的 `MIGRATION_DATABASE_URL`，核对目标主机、端口、库名、密码和 CA。在管理机加载更新后的 `migration.env` 并执行 `/opt/homeguard/homeguard migrate status`，然后按第 4 节以运行账号检查版本表。使用与备份匹配的版本时应为预期版本且 `dirty=false`；要继续升级时再执行目标版本的 `migrate up`。
5. 恢复相应版本的配置并保留更新后的连接串，先启动控制面，再启动网关。使用备份中已有的管理员账号按第 7 节验收。备份时点之后产生的数据仍在原库。

数据库客户端的 TLS 校验、归档格式和恢复参数可查阅 PostgreSQL 官方文档。[TLS 连接](https://www.postgresql.org/docs/18/libpq-ssl.html) · [pg_dump](https://www.postgresql.org/docs/18/app-pgdump.html) · [pg_restore](https://www.postgresql.org/docs/18/app-pgrestore.html)
