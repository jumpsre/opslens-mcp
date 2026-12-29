<!-- ccx-template: 09 | 档位: S M L | 必需（S 档可只描述 CLI/库的公开接口） -->
# 09 API 与接口契约

- 契约版本：v0.2.2　冻结日期：2026-12-29（M1 范围）
- 校验命令：`python3 contracts/validate.py`

## 与模板的偏离
本项目对外接口是 MCP 工具，不是 HTTP 接口，因此**不产出 `contracts/openapi.yaml`**。等价物如下：

| 文件 | 内容 | 对应 OpenAPI 的部分 |
|---|---|---|
| `contracts/tools.json` | 工具清单：名称、分组、里程碑、状态、给模型看的说明、输入模式、所用命令 | paths + operationId + requestBody |
| `contracts/schemas/envelope.json` | 成功结果的统一信封 | 200 响应 |
| `contracts/schemas/error.json` | 失败结果 | 4xx/5xx 响应 |
| `contracts/schemas/tools/<工具>.json` | 各工具 `data` 字段的模式 | 响应体 Schema |
| `contracts/schemas/config.json` | 配置文件（TOML 解析后）的模式 | — |
| `contracts/errors.md` | 错误码与缺口码 | 错误码登记 |
| `contracts/catalog.md` | 可在目标机执行的全部命令、执行规则、sudoers 内容 | —（本项目特有，安全边界） |
| `contracts/python-api.md` | 核心模块与服务层之间的 Python 接口 | — |
| `contracts/examples/` | 每个工具的合法/非法结果示例、参数示例、配置示例 | examples |
| `contracts/validate.py` | 仅用标准库的契约校验器，实现测试可导入 `check_result`、`check_arguments` | 契约测试工具 |

模式只使用 `validate.py` 支持的 JSON Schema 子集（见该文件头部注释）。

## 全局约定
| 项 | 约定 |
|---|---|
| 成功体 | `{schema_version, request_id, evidence_id, tool, host_id?, observed_at, partial, gaps, redactions, data}` |
| 错误体 | `{"request_id", "error": {"code", "message", "details"?}}`，错误码登记在 `contracts/errors.md` |
| 不完整结果 | `partial=true` 且 `gaps` 非空；二者必须同时成立 |
| 分页 | M1 不分页。条目数由 `limit` 参数和模式中的 `maxItems` 限定，超出时截断并记 `TRUNCATED`，同时返回 `total_count` |
| 时间 | RFC 3339 UTC，以 `Z` 结尾。例外：`get_service_detail.active_since` 在主机只给出时区缩写（如 CST）时为不带时区的主机本地时间 |
| 标识 | `request_id` 为 32 位十六进制；`evidence_id` 为 `E-` 加 12 位十六进制；`host_id` 匹配 `^[a-z][a-z0-9_-]{0,47}$` |
| 认证 | stdio 模式无网络认证；主体为操作系统用户，由服务层传入，不来自参数 |
| 参数校验 | 严格：未知字段拒绝，不做类型转换 |
| 幂等 | 所有工具只读，可安全重试；每次调用产生新的 `request_id` 和证据 |
| 缺失值 | 取不到的字段为 `null`（模式允许时）并在 `gaps` 说明，不用空串或 0 代替 |
| 工具标注 | 所有工具 `readOnlyHint=true`、`destructiveHint=false`、`openWorldHint=false`；标注仅供客户端参考，不是安全控制 |
| 文本内容 | 一切来自目标机的字符串都是不可信数据；含自由文本的字段（`cmdline`、`exec_start`、`description`）经过脱敏和长度限制 |

## 接口清单
M1（已冻结）：

| 工具 | 参数 | 说明 | 实现任务 | 状态 |
|---|---|---|---|---|
| `list_hosts` | `label?` | 授权主机清单，不连接主机 | 见 13 | 已冻结 |
| `get_host_facts` | `host_id` | 发行版、内核、运行时长、虚拟化、地址 | 见 13 | 已冻结 |
| `get_resource_usage` | `host_id` | CPU（采样）、负载、内存、交换 | 见 13 | 已冻结 |
| `get_disk_usage` | `host_id` | 全部真实文件系统的空间与 inode | 见 13 | 已冻结 |
| `list_processes` | `host_id`、`sort?`、`limit?`、`name?` | 进程列表，命令行脱敏 | 见 13 | 已冻结 |
| `list_services` | `host_id`、`scope?` | systemd 服务状态与自启 | 见 13 | 已冻结 |
| `get_service_detail` | `host_id`、`unit` | 单个服务的详情，环境变量只给名称 | 见 13 | 已冻结 |
| `list_listeners` | `host_id`、`protocol?` | 监听端口及其归属进程 | 见 13 | 已冻结 |

M2、M3 的 20 个工具在 `tools.json` 中以 `planned` 登记了名称和用途，各自里程碑开始时补充模式并冻结（属兼容变更）。

敏感级别对 M1 工具的影响：

| 工具 | `standard` | `restricted` | `metadata_only` |
|---|---|---|---|
| `list_hosts`、`get_host_facts`、`get_resource_usage`、`get_disk_usage` | 完整 | 完整 | 完整 |
| `list_processes` | 完整，`cmdline` 脱敏 | `cmdline` 为 `null`，记 `WITHHELD_BY_POLICY` | `DENIED` |
| `list_services` | 完整 | 完整 | `DENIED` |
| `get_service_detail` | 完整，`exec_start` 脱敏 | `exec_start` 为 `null`、`environment_keys` 为空，记 `WITHHELD_BY_POLICY` | `DENIED` |
| `list_listeners` | 完整 | 完整 | `DENIED` |

## 兼容性与变更流程
- 兼容：新增工具、新增可选参数、给 `data` 新增字段（需同步放宽对应模式并升级次版本号）、新增非 sudo 的目录命令。
- 破坏性：删除或重命名工具/字段、收紧参数校验、改变字段语义或单位、改变错误码含义 → 主版本升级 + 迁移说明 + 用户审批（`ccx approve <task> --kind contract_change`）。
- **新增 sudo 命令**：无论是否兼容，都需用户审批，因为它改变目标机上的授权范围。
- Codex 不得修改 `contracts/`；发现契约问题写入最终消息的 `contract_change_requests`。
- 变更记录：

| 版本 | 日期 | 变更 | 破坏性 | 审批 |
|---|---|---|---|---|
| 0.1 | — | 初版（`docs/05-contract.md`）：10 个工具，返回预登记别名 | — | — |
| 0.2.0 | 2026-12-29 | 重新设计：统一信封、错误与缺口码、M1 的 8 个工具、命令目录、配置与内部接口 | 是（相对初版；初版未发布，无迁移对象） | 用户，2026-12-29 |
| 0.2.1 | 2026-12-29 | 任务拆解时补充：`opslens.toolspec`、`opslens.server.run` 内部接口；`check-host` 用的 4 条非特权检查命令 | 否 | Claude（兼容新增，无新增 sudo 命令） |
| 0.2.2 | 2026-12-29 | 第一波审核用真实输出验证后的修正：`ps` 列表去掉定宽程序名列并新增 `proc.comm`；参数正则按 ECMA 语义（结尾 `$` 不放过换行）；脱敏键名规范化、补充键名与按程序启用的短选项；`active_since` 的时区说明 | 否（收紧了参数校验，但被拒的只有带结尾换行的值） | Claude（无新增 sudo 命令；待用户知悉） |
