# homelab-gateway

同一 Git 仓库下的 `be/` 是 Go、Gin 和 PostgreSQL 服务，`fe/` 是 React、TypeScript 和 Vite 入口。开发工具版本为 Go 1.27.4、Node 26.13.1 和 pnpm 12.21.0。

## 配置 ainode1 开发数据库

从仓库根目录执行以下 PowerShell 命令。需要具有 ainode1 Docker 权限的 SSH 账号，以及已验证的主机公钥记录。本机使用参考项目交接的 SSH 文件；其他工作站可替换路径。

```powershell
$keys = 'C:/workSpace/gpu-workspace/aivideo-platform/credentials/ssh'
$sshConfig = @{
    IdentityFile = "$keys/id_ed25519_gpu1"
    KnownHostsFile = "$keys/known_hosts"
}
.\scripts\dev-db.ps1 @sshConfig -Setup
.\scripts\dev-db.ps1 @sshConfig
```

第一条脚本命令准备数据库角色，并将两份连接配置保存到本机已被 Git 忽略的 `.local/`。第二条启动前台 SSH 隧道，需保持窗口运行。已有隧道时可直接使用。脚本从容器动态发现远端回环端口，本机隧道默认监听 `127.0.0.1:15447`。

ainode1 上的专用容器 `homelab-gateway-dev-db` 使用 PostgreSQL 18.7，数据库为 `homelab_gateway_dev`，持久卷为 `homelab-gateway-dev-pgdata`。数据库引导账号只在容器管理时使用。迁移角色 `gateway_migrator` 拥有 public schema，服务角色 `gateway_runtime` 只读。开发凭据位于远端用户目录的 `.config/homelab-gateway/`。

## 迁移与启动后端

隧道就绪后，在新的 PowerShell 窗口从仓库根目录运行：

```powershell
$env:MIGRATION_DATABASE_URL = (Get-Content .local/migration-database-url -Raw).Trim()
cd be
go run . migrate up
go run . migrate status
Remove-Item Env:MIGRATION_DATABASE_URL
$env:DATABASE_URL = (Get-Content ../.local/database-url -Raw).Trim()
go run . serve
```

默认地址为 [http://127.0.0.1:18447/healthz](http://127.0.0.1:18447/healthz)，可通过 `LISTEN_ADDR` 调整。服务启动和健康检查都要求数据库版本与程序一致且迁移已完成。HTTP 200 表示此时可用。

迁移使用 golang-migrate 和嵌入二进制的 `be/sql/*.sql`。版本 1 仅登记基线。后续变更追加成对的 `NNNNNN_name.up.sql` 和 `NNNNNN_name.down.sql`，并同步更新服务期望的版本。`migrate status` 读取当前状态，`migrate down N` 会回退指定的正整数步。

## 前端与 CI

在 `fe/` 运行：

```powershell
pnpm install --frozen-lockfile
pnpm test
pnpm build
pnpm dev
```

根目录的 GitLab CI 并行检查前后端。后端作业使用流水线自己的 PostgreSQL 服务，前端作业使用锁文件安装依赖并执行测试、类型检查与构建。
