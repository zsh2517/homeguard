# HomeGuard 正式部署

以下以两台使用 systemd 的 Linux 主机为例。中心主机运行控制面和 PostgreSQL，控制面通过 `https://id.example.net` 提供登录与节点连接。远端主机运行网关，在局域网端口 `18448` 上接收站点请求。请将域名、端口、上游地址和 CPU 架构替换为实际值。安装与运维命令在对应主机的 root Bash 终端执行，首次建库示例使用本机 PostgreSQL 的 `postgres` 系统账户。

## 安装二进制

控制面和网关使用同一个可执行文件，包含管理页面、静态资源和 SQL 迁移。Linux x86-64 主机可以在 GitLab 成功流水线的 `package-linux-amd64` 作业下载产物。解开 GitLab 产物压缩包，进入其中的 `dist/` 目录，校验并解出 `homeguard`。

```bash
sha256sum -c SHA256SUMS
tar -xzf homeguard-linux-amd64.tar.gz
```

也可以在构建机上使用 Go 1.27.4，从仓库根目录编译。

```bash
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o build/homeguard .
```

自行编译 ARM64 版本时将 `GOARCH` 改为 `arm64`。把对应二进制传到目标主机，然后从含有 `homeguard` 可执行文件的目录创建服务用户并安装程序。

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
| `/opt/homeguard/migration.env` | `root:root 0600` | 仅中心主机运维时使用的数据库迁移凭据 |

## 中心主机：初始化数据库

示例使用专用空库 `homeguard`。项目 CI 使用 PostgreSQL 18。先安装并启动 PostgreSQL，准备好 `psql`、`pg_dump`、`pg_restore` 和 `openssl`。示例 TCP 连接仅经过回环地址，确保 `pg_hba.conf` 允许两个专用角色通过密码连接。如果 PostgreSQL 独立部署，在数据库主机创建角色和库，在中心主机保存对应的连接串，并使用可验证服务器证书的连接，例如 `sslmode=verify-full`。

以下代码块仅在首次安装的空环境执行。它为每个角色生成独立随机密码，并将连接串写入中心的凭据文件。迁移 SQL 引用固定角色名 `gateway_runtime`。

```bash
(
  set -e
  umask 077
  cd /opt/homeguard
  test ! -e homeguard.env && test ! -e migration.env || {
    echo '凭据文件已存在，请按升级流程操作' >&2
    exit 1
  }
  export HG_MIGRATION_PW HG_RUNTIME_PW
  HG_MIGRATION_PW=$(openssl rand -hex 32)
  HG_RUNTIME_PW=$(openssl rand -hex 32)
  printf 'MIGRATION_DATABASE_URL=postgres://gateway_migrator:%s@127.0.0.1:5432/homeguard?sslmode=disable\n' \
    "$HG_MIGRATION_PW" >migration.env
  printf 'DATABASE_URL=postgres://gateway_runtime:%s@127.0.0.1:5432/homeguard?sslmode=disable\n' \
    "$HG_RUNTIME_PW" >homeguard.env

  runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d postgres <<'SQL'
\getenv migrator_password HG_MIGRATION_PW
\getenv runtime_password HG_RUNTIME_PW
CREATE ROLE gateway_migrator LOGIN PASSWORD :'migrator_password';
CREATE ROLE gateway_runtime LOGIN PASSWORD :'runtime_password';
CREATE DATABASE homeguard;
REVOKE ALL ON DATABASE homeguard FROM PUBLIC;
GRANT CONNECT ON DATABASE homeguard TO gateway_migrator, gateway_runtime;
\connect homeguard
ALTER SCHEMA public OWNER TO gateway_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO gateway_runtime;
SQL
)
```

执行迁移，然后给运行角色授予版本表的读取权限。业务表、序列和审计表的权限由各版本迁移分配。启动检查会拒绝超级用户、`public` 架构所有者及其成员，以及能写迁移版本表的角色。

```bash
(
  set -e
  cd /opt/homeguard
  set -a
  . ./migration.env
  set +a
  ./homeguard migrate status
  ./homeguard migrate up
  ./homeguard migrate status
  runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d homeguard \
    -c 'GRANT SELECT ON public.schema_migrations TO gateway_runtime'
)
```

本版本预期输出 `version=25 dirty=false`。接着用运行角色初始化首个管理员，在终端提示处输入 8–72 字节的密码。此命令仅在用户表为空时创建账户。

```bash
(
  set -e
  cd /opt/homeguard
  set -a
  . ./homeguard.env
  set +a
  read -rs -p '首个管理员 admin 的密码：' GATEWAY_BOOTSTRAP_PASSWORD
  printf '\n'
  export GATEWAY_BOOTSTRAP_PASSWORD
  ./homeguard bootstrap-admin admin
)
```

## 中心主机：配置控制面和 HTTPS

在中心主机创建 `/opt/homeguard/homeguard.toml`，将控制面绑定到供同机前置代理使用的回环地址。

```bash
cd /opt/homeguard
install -o root -g homeguard -m 0640 /dev/null homeguard.toml
cat > homeguard.toml <<'TOML'
[control]
listen = "127.0.0.1:18447"
public_url = "https://id.example.net"
TOML
```

`public_url` 是浏览器、Passkey 和 OIDC 客户端使用的控制面公共地址，填写稳定的完整来源。控制面每次启动都会在数据库中保留 ID 为 1 的节点。以上配置省略 `self_token`，该身份预留给未来的网关，其他节点可用自己的 Token 连接。

中心域名应解析到前置代理。在 Caddy 与控制面同机的部署中，将下列站点块加入现有 Caddyfile，把域名换成实际值，并为其配置可用的 TLS 证书或启用自动 HTTPS。普通 HTTP 请求和 gRPC 双向流共用公网 443 端口。

```caddyfile
id.example.net {
    @nodes path /homeguard.node.v1.Control/*
    reverse_proxy @nodes h2c://127.0.0.1:18447
    reverse_proxy 127.0.0.1:18447
}
```

```bash
caddy validate --config /etc/caddy/Caddyfile
systemctl reload caddy
```

远端网关会校验中心 HTTPS 的主机名和证书链。使用私有 CA 时，把签发 CA 加入网关主机的信任库。其他代理也需支持客户端 HTTP/2、将上述路径通过 gRPC/h2c 转发到控制面并允许长时间双向流。使用 nginx 时，该路径使用 `grpc_pass grpc://127.0.0.1:18447`，普通页面使用 `proxy_pass`。如需在审计中记录客户端 IP，在「系统管理 → 前置代理」中设置实际代理地址和它写入的请求头。[Caddy 反向代理文档](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

## 两种角色共用的 systemd 单元

在每台主机安装以下单元。启动前先完成该主机的 TOML 和 `homeguard.env` 配置。systemd 以专用用户运行服务，仅向进程提供该主机运行所需的环境变量。配置文件和程序由 root 维护。

```bash
cat > /etc/systemd/system/homeguard.service <<'UNIT'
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
UNIT
systemctl daemon-reload
systemctl enable --now homeguard.service
systemctl status homeguard.service --no-pager
```

配置或 Token 变更后运行 `systemctl restart homeguard`。可通过 `journalctl -u homeguard -n 50 --no-pager` 查最近的启动与连接日志。[systemd.exec 执行环境说明](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)

## 远端主机：注册网关并分配站点

1. 在中心的「节点管理」添加一个节点，复制生成的节点 Token。
2. 在远端完成二进制安装，然后执行以下首次配置命令。允许网关访问中心地址和本站点的上游，并在主机或路由器的防火墙上仅向预定局域网或 VPN 开放 HTTP 入口端口 `18448`。
3. 按上一节安装并启动 systemd 单元。回到「节点管理」，确认该节点显示「在线」。

```bash
(
  set -e
  cd /opt/homeguard
  umask 077
  test ! -e homeguard.env
  read -rs -p '粘贴该节点的 Token：' node_token
  printf '\n'
  test -n "$node_token"
  printf 'HOMEGUARD_NODE_TOKEN=%s\n' "$node_token" >homeguard.env
  install -o root -g homeguard -m 0640 /dev/null homeguard.toml
  cat >homeguard.toml <<'TOML'
[gateway]
listen = "0.0.0.0:18448"
control_url = "https://id.example.net"
control_token = "${HOMEGUARD_NODE_TOKEN}"
TOML
)
```

在控制面的「站点管理」创建或编辑站点，勾选实际能够访问目标上游的网关节点。示例主入口填 `http://nas.home.arpa:18448`，上游可以是 `http://192.168.1.10:8080` 或 `https://nas.internal:8443`。将入口域名解析到所选网关。当前版本站点的主入口和附加入口只接受 **HTTP** 来源；控制面公共地址、节点连接与上游地址各自支持 HTTPS。每个身份仅接受一个活动连接，多台网关使用各自的节点 Token。

### 为节点导出前置网关配置

在「节点管理」找到目标节点，打开「导出前置网关配置」。首次打开会勾选分配给该节点的全部站点；按需取消勾选。每个勾选站点的主域名和别名一同导出。将代理目标填为 **Nginx 或 Caddy 能访问的 HomeGuard 数据面地址**。两者同机时可使用 `127.0.0.1:18448`，分机时填写网关的地址和实际监听端口。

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

导出使用标准前置端口 80 和 443。站点原先登记的入口地址仍用于生成登录和 OIDC 回调链接；请在启用鉴权的站点核对浏览器能够到达该地址。

### 可选：中心同时运行一个网关

在中心的 `homeguard.env` 中单独生成一个保留节点 Token。此命令首次生成后保留原值。

```bash
cd /opt/homeguard
if ! grep -q '^HOMEGUARD_SELF_TOKEN=' homeguard.env; then
  printf 'HOMEGUARD_SELF_TOKEN=%s\n' "$(openssl rand -hex 32)" >>homeguard.env
fi
```

将中心 TOML 改为以下两段并重启服务。这个本机网关与远端网关使用相同的 gRPC 注册流程。`control.self_token` 始终决定节点 1 的凭据，控制面启动时同步其摘要，网页只允许为它改名。

```toml
[control]
listen = "127.0.0.1:18447"
public_url = "https://id.example.net"
self_token = "${HOMEGUARD_SELF_TOKEN}"

[gateway]
listen = "0.0.0.0:18448"
control_url = "http://127.0.0.1:18447"
control_token = "${HOMEGUARD_SELF_TOKEN}"
```

同一进程中的两个 `listen` 填写相同地址时也可共用监听器。普通请求按 Host 分流，控制域名进入控制面，其他域名按本站点分配处理。

## 验收

在中心主机和可访问其公共域名的机器上分别检查健康端点和 OIDC 发现文档。健康检查应返回 200。第二条命令使用 `jq` 读取发现文档的 `issuer`，应与配置的外部地址一致。

```bash
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18447/healthz
curl -fsS https://id.example.net/.well-known/openid-configuration | jq -r .issuer
```

在网关主机执行以下命令，并将站点域名替换为已分配给该节点的入口。第一项应返回 404；第二项应得到已配置上游的页面，或该站点的登录提示。需要端到端验证账户登录时，用浏览器从实际入口访问并完成登录。

```bash
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' \
  -H 'Host: unassigned.invalid' http://127.0.0.1:18448/
curl --noproxy '*' -i --resolve nas.home.arpa:18448:127.0.0.1 \
  http://nas.home.arpa:18448/
```

如果未知域名返回 503，请检查「节点管理」里的在线状态、Token、中心证书以及代理的 HTTP/2 转发。节点首次取得配置前，或与中心断开超过 15 秒租期后，会暂停接收站点请求。若已在线但配置的站点返回 404，应核对站点是否启用、域名和节点分配是否正确。

## 升级与回退

在维护窗口先停止各网关及控制面的服务。备份控制面的整个数据库（含 OIDC 密钥、系统设置密钥和节点注册记录）、当前二进制、TOML 和两个凭据文件。下例在中心的 root Bash 中执行，记下输出的备份目录。其他网关分别保存自己的二进制、TOML 和 `homeguard.env`。

```bash
systemctl stop homeguard
backup=/var/backups/homeguard/$(date -u +%Y%m%dT%H%M%SZ)
(
  set -e
  umask 077
  install -d -m 0700 "$backup"
  cp -p /opt/homeguard/{homeguard,homeguard.toml,homeguard.env,migration.env} "$backup/"
  runuser -u postgres -- pg_dump -Fc -d homeguard >"$backup/homeguard.dump"
  pg_restore --list "$backup/homeguard.dump" >/dev/null
  printf '备份目录：%s\n' "$backup"
)
```

在各主机安装各自架构的新二进制。先在中心按「初始化数据库」的迁移代码块执行新版本的 `migrate up` 和授权，再启动中心，最后启动远端网关，复查健康状态、节点与站点。部署目录和安装命令与首次安装一致。配置格式有变化时，先按目标版本的文档更新 TOML。

回退前先停止服务。若升级前后数据库版本相同，可直接安装备份二进制并恢复配套配置。若迁移已改变结构，可用升级前的整库备份恢复到**新数据库**。下面在同一个 root Bash 中使用上面的 `backup` 变量和本例数据库名；跨会话时先将 `backup` 设为实际目录。数据库角色留在同一集群，每次演练使用尚未占用的恢复数据库名。

```bash
(
  set -e
  : "${backup:?请先设置实际备份目录}"
  restore_db=homeguard_restore_$(date -u +%Y%m%d%H%M%S)
  runuser -u postgres -- createdb --template=template0 "$restore_db"
  runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d postgres \
    -c "REVOKE ALL ON DATABASE $restore_db FROM PUBLIC" \
    -c "GRANT CONNECT ON DATABASE $restore_db TO gateway_migrator, gateway_runtime"
  runuser -u postgres -- pg_restore --exit-on-error --single-transaction \
    --dbname="$restore_db" <"$backup/homeguard.dump"
  cd /opt/homeguard
  install -o root -g root -m 0755 "$backup/homeguard" homeguard
  install -o root -g homeguard -m 0640 "$backup/homeguard.toml" homeguard.toml
  install -o root -g root -m 0600 "$backup/homeguard.env" homeguard.env
  install -o root -g root -m 0600 "$backup/migration.env" migration.env
  sed -i "s@/homeguard?@/$restore_db?@" homeguard.env migration.env
  set -a
  . ./migration.env
  set +a
  ./homeguard migrate status
)
```

核对版本与旧二进制匹配后再启动中心和已恢复到对应版本的网关。恢复采用备份时点的数据；升级后产生的数据仍在原库。跨 PostgreSQL 集群恢复时应先在目标集群创建相应角色，并保留对象所有权和权限。`migrate down N` 是按步数回退结构的命令，部分回退会删除数据；需要保留回退前数据时使用已验证的备份。[PostgreSQL pg_dump 文档](https://www.postgresql.org/docs/18/app-pgdump.html)
