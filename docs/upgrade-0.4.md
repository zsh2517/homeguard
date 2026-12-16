# 从 HomeGuard 0.3.0 升级至 0.4.0

> 本文保留 0.4.0 迁移与回退步骤。升级到 0.5.0 请参阅[节点权限与版本 30 迁移指南](node-permissions.md)。

本次升级将数据库从版本 26 升至 29，需要停机迁移。只运行网关的节点无需连接 PostgreSQL。旧控制面和新控制面不能同时使用该库。示例沿用[部署指南](deployment.md)中的路径、角色和 systemd 服务名，若服务运行在 `/opt/homeguard/bin`，请使用实际的可执行文件路径。

## 迁移内容和影响

| 版本 | 原有数据如何处理 | 上线后要检查的内容 |
| --- | --- | --- |
| 27 | 原用户和站点不加入任何组。本站名单、保留的非公开设置、独立密码和原会话继续使用。新增组关系，调整密码归属和会话外键。 | 组和站点独立授权，任一允许即可。公开组会使全部成员站点允许匿名访问。 |
| 28 | 已有会话保持原到期时间。两项登录有效期初始均为 720 分钟。邀请码原摘要仍能验证。 | 只有新邀请码可重新查看和复制。账户方式的站点签发仍受系统会话剩余时长限制。 |
| 29 | 原鉴权审计模式和历史数据不变。所有站点的新增访问日志默认设为基础信息。 | 访问量大时注意日志增长，敏感站点上线前核对参数记录范围。历史登录事件没有可回填的会话编号。 |

旧 API 客户端省略 `site_group_id`、`allowed_user_group_ids`、`user_group_ids`、`request_log_mode` 时，保留原有对应配置。显式传入 `site_group_id: 0` 解除站点归属。在名单生效时提交空数组会撤销对应名单。网站组和用户组管理接口分别为 `/api/site-groups` 和 `/api/user-groups`。

## 升级步骤

1. 在隔离恢复库先演练，记录旧站点数量、原审计模式、关键站点的登录方式和可访问用户。迁移会锁定站点、密码和会话等表，并为审计表增加索引。请按实际数据量预留维护时间和磁盘空间。
2. 将入口切入维护状态，停止所有旧控制面写入。按[部署指南第 8 节](deployment.md#8-备份导入已有数据和升级)备份整库、各节点二进制、配置和密钥，确认备份可恢复。保留数据库内的密钥表。管理机使用迁移账号，运行账号继续保持原有限制。
3. 在管理机放好 **0.4.0** 二进制。先用下列命令核对目标库，原库应返回 `version=26 dirty=false`。如果版本更旧，请先了解[版本 26 的兼容说明](access-settings.md)，在恢复库演练从实际版本升级。若显示 `dirty=true`，暂停升级并排查失败原因，不要直接修改版本号。

```bash
(
  set -ea
  . /opt/homeguard/migration.env
  /opt/homeguard/homeguard migrate status
)
```

4. 确认使用与原部署一致的 `MIGRATION_DATABASE_URL` 和 `MIGRATION_RUNTIME_ROLE`。由一台管理机执行迁移，最后应返回 `version=29 dirty=false`。已有库无需重复初始化管理员。

```bash
(
  set -ea
  . /opt/homeguard/migration.env
  /opt/homeguard/homeguard migrate up
  /opt/homeguard/homeguard migrate status
)
```

5. 在目标库核对原有站点的初始状态。刚完成迁移时应全部未分组，`request_log_mode` 为 `basic`，`access_log_mode` 分布与升级前一致。

```sql
SELECT version, dirty FROM public.schema_migrations;
SELECT site_group_id, request_log_mode, access_log_mode, count(*)
FROM public.sites WHERE deleted_at IS NULL
GROUP BY site_group_id, request_log_mode, access_log_mode;
SELECT control_minutes, site_minutes FROM public.session_lifetimes;
```

6. 替换并启动新控制面，检查 `/healthz` 和服务日志。再更新并重启各网关，逐台核对版本、心跳与分配。远端节点也可按部署指南通过新控制面更新。旧网关不能采集新增访问日志。刷新所有已打开的管理页。
7. 解除维护前，验证原有的公开、账户和独立密码站点。用测试站点核对组权限、重复授权提示、撤权后的实际访问、站点 Cookie 到期及[登录与访问日志互查](access-logs.md)。按需调整[登录有效期和邀请设置](invitations-and-sessions.md)。访问日志需单独安排清理，页面仅生成 SQL。

## 失败与回退

优先停止所有实例，保留故障库并从升级前备份恢复到新库，配套恢复原二进制、配置、数据库连接和密钥。检查 `version=26 dirty=false` 后依次启动旧控制面和全部网关。备份之后的写入需另行核对。

仅在确认可以放弃新增数据、已另备份当前库且状态为 `version=29 dirty=false` 时，可用 **0.4.0** 的 `homeguard migrate down 3` 原地回退，再用 `migrate status` 验证版本 26。此操作会删除访问日志及会话关联、登录时长设置、邀请码密文、网站组和用户组、组授权及共享密码和相关会话。会保留本地密码、原邀请码摘要以及已有会话的实际到期时间。回退后按各站点本地设置鉴权，先核查权限再开放流量。
