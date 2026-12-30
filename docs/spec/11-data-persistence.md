<!-- ccx-template: 11 | 档位: M L | 可跳过：无持久化 -->
# 11 数据与持久化

## 存储选型
| 存储 | 用途 | 版本 | 备份策略 |
|---|---|---|---|
| SQLite 单文件 `<state_dir>/audit.sqlite`（权限 0600，WAL 模式） | 审计事件与证据 | 3.35 及以上 | 使用者按需复制文件；审计可用 `opslens audit --json` 导出 |
| TOML 配置 `~/.config/opslens/config.toml` | 主机清单与策略 | — | 使用者自行管理，不入本仓库 |

SQLite 写入通过 `asyncio.to_thread` 或等价方式执行，不阻塞事件循环（初版的缺陷）。

## 实体

### audit_event
只追加，不更新、不删除（保留期清理除外）。每次调用写两条：执行前 `START`，结束后 `END`。`START` 写入失败则不执行。

| 字段 | 类型 | 可空 | 默认 | 约束/索引 | 对应契约字段 |
|---|---|---|---|---|---|
| `seq` | INTEGER | 否 | 自增 | 主键 | — |
| `request_id` | TEXT | 否 | | 索引 | `request_id` |
| `phase` | TEXT | 否 | | `START` 或 `END` | — |
| `ts` | REAL | 否 | | Unix 时间；索引 | — |
| `subject` | TEXT | 否 | | | — |
| `tool` | TEXT | 是 | | 未知工具名记 `NULL`，不记录模型给的原始字符串 | `tool` |
| `host_id` | TEXT | 是 | | 仅当主机存在且已授权时记录；索引 | `host_id` |
| `arguments` | TEXT | 是 | | 通过校验的参数 JSON；未通过校验时为 `NULL` | — |
| `status` | TEXT | 是 | | `END` 时为 `OK`、`PARTIAL` 或错误码；`START` 时为 `NULL` | `error.code` |
| `commands` | TEXT | 是 | | `END` 时记录：JSON 数组，每项含目录条目名、是否 sudo、退出码、耗时毫秒、输出字节数 | — |
| `duration_ms` | INTEGER | 是 | | `END` 时 | — |
| `bytes_out` | INTEGER | 是 | | 返回给模型的结果字节数 | — |
| `redactions` | INTEGER | 是 | | | `redactions` |
| `config_digest` | TEXT | 否 | | 配置文件 sha256 | — |

| `source` | TEXT | 是 | | 表结构版本 2 新增。HTTP 模式下为来源地址；stdio 模式为 `NULL` | — |

不记录：命令的 stdout/stderr、未通过校验的参数原文、任何密钥。

### evidence
成功（含不完整）的调用各存一条，内容是**返回给模型的同一份**已脱敏结果。

| 字段 | 类型 | 可空 | 默认 | 约束/索引 | 对应契约字段 |
|---|---|---|---|---|---|
| `evidence_id` | TEXT | 否 | | 主键 | `evidence_id` |
| `request_id` | TEXT | 否 | | 唯一 | `request_id` |
| `host_id` | TEXT | 是 | | 索引 | `host_id` |
| `tool` | TEXT | 否 | | | `tool` |
| `observed_at` | TEXT | 否 | | RFC 3339 UTC | `observed_at` |
| `payload` | TEXT | 否 | | 完整信封 JSON（键排序） | 整个结果 |
| `sha256` | TEXT | 否 | | `payload` 的摘要 | — |
| `expires_at` | REAL | 否 | | 写入时间 + 保留期 | — |

### auth_event（表结构版本 2，仅 HTTP 模式写入）
认证失败记录。只追加。

| 字段 | 类型 | 可空 | 说明 |
|---|---|---|---|
| `seq` | INTEGER | 否 | 主键，自增 |
| `ts` | REAL | 否 | Unix 时间；索引 |
| `source` | TEXT | 否 | 来源地址 |
| `reason` | TEXT | 否 | `missing`、`invalid`、`expired`、`blocked` 之一 |
| `count` | INTEGER | 否 | 本条代表的失败次数 |

限量规则：同一 `(source, reason)` 在 60 秒内只写一条；这 60 秒内后续的失败累加到内存计数，并入下一条记录的 `count`。因此大量失败请求不会撑大审计库。不记录令牌、请求头或任何请求内容。

### schema_meta
| 字段 | 类型 | 说明 |
|---|---|---|
| `version` | INTEGER | 当前表结构版本，首版为 1；契约 0.5.0 起为 2（原地升级，保留数据） |

## 关系图
```mermaid
erDiagram
  AUDIT_EVENT }o--|| REQUEST : "request_id (START, END)"
  EVIDENCE |o--|| REQUEST : "request_id"
```
`REQUEST` 不是表，只表示同一个 `request_id`。

## 迁移规范
- 初版的 `audit`、`evidence` 表（JSON 配置时代）不迁移：初版未在生产使用。新库使用新文件名 `audit.sqlite`。
- 表结构变更按 `schema_meta.version` 顺序执行，只追加迁移；启动时发现版本高于代码所知版本则拒绝启动。
- 本项目没有生产数据库迁移。

## 数据保留与删除
- 证据默认保留 30 天，审计默认 180 天，见配置 `evidence_retention_days`、`audit_retention_days`。
- 清理在服务启动时和每 24 小时执行一次，硬删除过期行。
- 使用者可直接删除 `audit.sqlite` 清空全部数据；下次启动重建。
- 证据内容是脱敏后的；审计库仍应视为内部数据，不提交到仓库（`.gitignore` 已含 `*.sqlite*`）。
