# homelab-gateway

一个 Go 进程提供两个 HTTP 服务。控制平面提供 React 管理界面、账户 API 和 OIDC 登录；数据平面按请求的 Host 匹配站点，检查访问权限，再将请求转发到上游。账户、站点、访问名单、会话和 OIDC 签名密钥保存在 PostgreSQL 中。

## 启动开发环境

开发工具版本为 Go 1.27.4、Node 26.13.1 和 pnpm 12.21.0。以下 PowerShell 命令从仓库根目录执行。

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

   隧道在前台监听 `127.0.0.1:15447`，自动发现远端容器的回环端口。开发库为 `homelab_gateway_dev`，容器为 `homelab-gateway-dev-db`，持久卷为 `homelab-gateway-dev-pgdata`。远端凭据在 `~/.config/homelab-gateway/`，本机连接配置保存在 Git 忽略的 `.local/`。

2. 在另一个窗口构建控制界面，应用迁移。

   ```powershell
   cd fe
   pnpm install --frozen-lockfile
   pnpm build
   cd ../be
   $env:MIGRATION_DATABASE_URL = (Get-Content ../.local/migration-database-url -Raw).Trim()
   go run . migrate up
   go run . migrate status
   Remove-Item Env:MIGRATION_DATABASE_URL
   $env:DATABASE_URL = (Get-Content ../.local/database-url -Raw).Trim()
   ```

3. 空库首次运行时创建管理员。密码由引导命令从环境变量读取；已有用户时，重复执行保留账户和密码。

   ```powershell
   $env:GATEWAY_BOOTSTRAP_PASSWORD = Read-Host '首个管理员密码' -MaskInput
   go run . bootstrap-admin admin
   Remove-Item Env:GATEWAY_BOOTSTRAP_PASSWORD
   ```

4. 在 `be/` 运行 `go run . serve`，打开 [开发控制台](http://localhost:18447)。默认数据端口为 `18448`，控制面就绪端点为 `/healthz`。直接运行可执行文件时可设置 `GATEWAY_CONFIG` 为配置文件的绝对路径。静态文件目录相对于配置文件解析。

## 监听与站点

仓库根目录的 `gateway.toml` 定义启动配置：

```toml
[control]
listen = "127.0.0.1:18447"
public_url = "http://localhost:18447"
ui_dir = "fe/dist"

[data]
listen = "127.0.0.1:18448"
```

- 两个 `listen` 不同，控制端口接受任意 Host；数据端口仅按已启用站点的域名路由，未知域名返回 404。
- 两个 `listen` 相同，进程共用一个监听器；只有 `public_url` 的主机名进入控制平面，其余流量进入数据平面。
- 控制平面域名为保留名称。控制面 `public_url` 也是固定的 OIDC issuer，需填写浏览器能访问的 HTTP 地址。局域网部署时相应更改监听地址、端口和 DNS；开发默认只绑定回环。
- 在「站点」中添加访问地址，例如 `http://nas.home.arpa:18448`，并让该域名解析到网关。上游支持 HTTP 或 HTTPS，可带路径前缀。HTTPS 默认使用系统信任根；使用自签名证书时可仅为该站点开启忽略证书校验。站点和授权的修改提交后对新请求生效。

站点的「回源 Host」可选上游 URL 的域名和端口（默认）、客户端请求的 Host（保留端口），或自定义域名及可选端口。例如将上游设为 `https://httpbin.org`、自定义 Host 设为 `echo.home.arpa` 时，网关连接并校验 `httpbin.org`，HTTP Host 为 `echo.home.arpa`。选择的上游需要能接受该 Host。

## 账户与会话

管理员可以管理用户、站点与站点授权；普通用户可以查看本人信息。新站点默认采用指定用户名单，还可选择公开访问或允许所有已登录用户。管理员访问代理站点也按站点策略判断。

受保护站点通过 OIDC 授权码流程和 PKCE 登录。控制面登录后，访问其他已授权站点可以复用控制面会话。每个站点的回调地址为其外部访问地址加 `/_gateway/oidc/callback`。网关会话 Cookie 在回源前剥离。账户禁用或控制面注销会使关联站点会话失效，移除某站点授权只影响该站点的后续请求。已建立的长连接在重连时重新鉴权。

## 数据库与测试

迁移位于 `be/sql/`，使用 golang-migrate，启动前显式执行。版本 1 为基线，版本 2 添加用户和站点，版本 3 添加 OIDC 与站点会话，版本 4 添加回源 Host 配置。迁移角色负责 DDL，运行角色 `gateway_runtime` 只对业务表具有所需权限，并保持迁移版本表只读。`migrate status` 是只读操作，`migrate down N` 回退指定步数，回退业务迁移会删除相应数据。

- 在 `be/` 运行 `go test ./...` 和 `go vet ./...`，在 `fe/` 运行 `pnpm test` 和 `pnpm build`。
- GitLab CI 在独立 PostgreSQL 实例上验证迁移，并用实际网关进程运行端到端测试。在已迁移、已创建开发管理员的测试库上也可手动运行：

  ```powershell
  # 在 be/ 下，DATABASE_URL 已指向测试库的 gateway_runtime 连接。
  go build -o ../.local/gateway-test.exe .
  $env:GATEWAY_TEST_BINARY = (Resolve-Path ../.local/gateway-test.exe).Path
  $env:GATEWAY_TEST_UI_DIR = (Resolve-Path ../fe/dist).Path
  $env:GATEWAY_TEST_ADMIN_PASSWORD = Read-Host '测试库 admin 密码' -MaskInput
  go test -v -count=1 ./integration
  Remove-Item Env:GATEWAY_TEST_ADMIN_PASSWORD
  ```
