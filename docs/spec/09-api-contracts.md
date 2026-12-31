<!-- ccx-template: 09 | 档位: S M L | 必需（S 档可只描述 CLI/库的公开接口） -->
# 09 API 与接口契约

- 契约版本：v0.5.1　冻结日期：2026-12-30（M1–M4 范围）（M1、M2、M3 范围）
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

M2（0.3.0 冻结）：

| 工具 | 参数 | 说明 | 所需权限 |
|---|---|---|---|
| `read_config` | `host_id`、`path` | 读配置文件，脱敏，最多 256 KiB | 文件对只读账户可读；路径在 `read_paths` 内 |
| `list_directory` | `host_id`、`path` | 列目录（不递归），最多 1000 项 | 路径在 `read_paths` 或 `log_paths` 内 |
| `get_kernel_params` | `host_id` | 31 个固定内核参数、透明大页、文件句柄用量 | 无 |
| `get_scheduled_tasks` | `host_id` | 系统 cron、cron.d、周期脚本名、有个人 crontab 的用户、systemd 定时器 | 用户 crontab 清单需 sudo 规则 |
| `read_journal` | `host_id`、`source?`、`unit?`、`since_minutes?`、`priority?`、`max_lines?`、`contains?` | 服务或内核的 journal，脱敏 | `systemd-journal` 组 |
| `read_log` | `host_id`、`path`、`max_lines?`、`contains?` | 日志文件末尾 1 MiB 内的匹配行，脱敏 | 文件可读（通常需 `adm` 组）；路径在 `log_paths` 内 |
| `get_process_detail` | `host_id`、`pid` | 单个进程的状态、资源、限制 | 他人进程的打开文件数需 root，取不到为 `null` |
| `list_connections` | `host_id`、`limit?` | 已建立的 TCP 连接，按出站/入站聚合 | 归属进程需 sudo 规则 |
| `get_network_config` | `host_id` | 网卡、路由、DNS、hosts | 无 |
| `get_io_stats` | `host_id` | 各磁盘 I/O（采样） | 无 |
| `list_containers` | `host_id` | Docker 容器清单 | sudo 规则 |

`get_runtime_info` 已从计划中移除：它只是解析命令行里的 JVM 参数，模型拿到 `get_process_detail` 的命令行后可以自己完成。

M3（0.4.0 冻结）：

| 工具 | 参数 | 说明 | 所需权限 |
|---|---|---|---|
| `get_accounts` | `host_id` | 本地账户、可登录性、高权限组成员、口令状态 | 口令状态需 sudo 规则；没有时相关字段为 `null` |
| `get_sudo_rules` | `host_id` | 全部 sudo 授权，谁有通用 sudo、谁免密 | sudo 规则（必需） |
| `get_sshd_config` | `host_id` | 安全相关的 sshd 设置 | 生效配置需 sudo 规则；否则读配置文件原文 |
| `get_firewall_status` | `host_id` | 防火墙服务是否运行、是否自启 | 无。**不含规则**（所需 sudo 命令未获批准） |
| `list_privileged_files` | `host_id` | set-uid/set-gid 程序、全局可写的文件与目录 | 无 |
| `get_pending_updates` | `host_id` | 待装更新、安全更新数量、是否需要重启 | 无。**仅 apt 系**（RHEL 系所需 sudo 命令未获批准） |
| `get_cluster_evidence` | `host_id` | 集群软件的进程、端口、对端连接、疑似 VIP | 对端归属需已有的两条 `ss` sudo 规则 |
| `summarize_access_log` | `host_id`、`path`、`top?` | 访问日志末尾 1 MiB 的流量统计，不返回原始行 | 路径在 `log_paths` 内 |

原计划的 `get_firewall_rules` 更名为 `get_firewall_status`，以如实反映它只报告服务状态。

敏感级别对 M3 工具的影响：

| 工具 | `standard` | `restricted` | `metadata_only` |
|---|---|---|---|
| `get_firewall_status`、`get_pending_updates` | 完整 | 完整 | 完整 |
| `get_accounts`、`get_sudo_rules`、`get_sshd_config`、`list_privileged_files` | 完整 | 完整 | `DENIED` |
| `get_cluster_evidence` | 完整，命令行线索来自脱敏后的命令行 | `hints` 为空，记 `WITHHELD_BY_POLICY` | `DENIED` |
| `summarize_access_log` | 完整 | `DENIED` | `DENIED` |

敏感级别对 M2 工具的影响：

| 工具 | `standard` | `restricted` | `metadata_only` |
|---|---|---|---|
| `get_kernel_params`、`get_io_stats`、`get_network_config` | 完整 | 完整 | 完整 |
| `list_directory` | 完整 | 完整 | `DENIED` |
| `list_connections` | 完整 | 完整 | `DENIED` |
| `read_config` | 完整，内容脱敏 | `content`、`line_count`、`encoding` 为 `null`，记 `WITHHELD_BY_POLICY` | `DENIED` |
| `get_scheduled_tasks` | 完整，内容脱敏 | 各 `content` 为 `null`，记 `WITHHELD_BY_POLICY` | `DENIED` |
| `get_process_detail` | 完整，`cmdline` 脱敏 | `cmdline` 为 `null`，记 `WITHHELD_BY_POLICY` | `DENIED` |
| `list_containers` | 完整，`command` 脱敏 | `command` 为 `null`，记 `WITHHELD_BY_POLICY` | `DENIED` |
| `read_journal`、`read_log` | 完整，脱敏 | `DENIED` | `DENIED` |

文件与日志类工具另受路径策略约束，见 `contracts/catalog.md` 的"路径策略"。

敏感级别对 M1 工具的影响：

| 工具 | `standard` | `restricted` | `metadata_only` |
|---|---|---|---|
| `list_hosts`、`get_host_facts`、`get_resource_usage`、`get_disk_usage` | 完整 | 完整 | 完整 |
| `list_processes` | 完整，`cmdline` 脱敏 | `cmdline` 为 `null`，记 `WITHHELD_BY_POLICY` | `DENIED` |
| `list_services` | 完整 | 完整 | `DENIED` |
| `get_service_detail` | 完整，`exec_start` 脱敏 | `exec_start` 为 `null`、`environment_keys` 为空，记 `WITHHELD_BY_POLICY` | `DENIED` |
| `list_listeners` | 完整 | 完整 | `DENIED` |

M5 第一批（契约 0.7.0）：

| 工具 | 参数 | 说明 | 实现任务 | 状态 |
|---|---|---|---|---|
| `list_block_devices` | `host_id` | 块设备、挂载状态、未使用的数据盘候选 | 见 13 | 已冻结 |
| `summarize_middleware` | `host_ids` | 跨主机的中间件部署清单：几套、各几个节点、观察到的客户端 | 见 13 | 已冻结 |
| `get_disk_usage` | `host_id`、`path?` | 新增：指定路径所在的文件系统 | 见 13 | 已冻结 |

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
| 0.2.2 | 2026-12-29 | 第一波审核用真实输出验证后的修正：`ps` 列表去掉定宽程序名列并新增 `proc.comm`；参数正则按 ECMA 语义（结尾 `$` 不放过换行）；脱敏键名规范化、补充键名与按程序启用的短选项；`active_since` 的时区说明 | 否（收紧了参数校验，但被拒的只有带结尾换行的值） | Claude（无新增 sudo 命令） |
| 0.3.0 | 2026-12-29 | M2：冻结 11 个工具；命令目录新增 M2 命令表与路径策略；占位符可嵌入参数；错误原因白名单；文本脱敏规则扩充；移除计划中的 `get_runtime_info`；修订审计主体来源、`labels` 键校验、解析异常统一。**新增 3 条 sudo 命令**：`ss -H -tnp state established`、`find /var/spool/cron -type f`、`docker ps -a --no-trunc --format json` | 否 | 用户，2026-12-29（三条 sudo 命令逐条批准） |
| 0.3.1 | 2026-12-29 | BE-021 审核后的修正：按字节截取的文本在解码前先去掉不完整的首行/末行（否则大于 1 MiB 的中文日志会被误判为二进制）；去掉 UTF-8 BOM；拒绝清单的扩展名规则覆盖密钥文件的备份副本（`server.key.bak`） | 否（拒绝清单略有收紧） | Claude（无新增 sudo 命令） |
| 0.4.1 | 2026-12-29 | M3 审核后的修正：集群软件匹配必须先满足进程名条件（真实进程表上曾把无关进程误认为 ZooKeeper）；cvtsudoers 命令别名键名更正为 `Command_Aliases` | 否 | Claude（无新增 sudo 命令） |
| 0.4.2 | 2026-12-30 | 真机测试（`docs/reports/realhost-2026-12-30.md`）后的修正：时间同步改用 `stat` 与 `chronyc`，不再调用会拉起 `systemd-timedated` 的 `timedatectl`；拒绝清单增加 `*_key`、`*_dsa`、`*_ecdsa`；连接复用套接字目录在 `state_dir` 过长时回退到 `XDG_RUNTIME_DIR`，否则启动即报配置错误；sudo 条目被拒后 600 秒内不重试；`check-host` 两处提示 | 否 | 用户确认（无新增 sudo 命令） |
| 0.5.0 | 2026-12-30 | M4 HTTP 服务形态：配置增加 `[server]` 与 `[principals.*]`；新模块 `opslens.auth`；`Gateway.call` 增加 `principal`、`source`；按调用方授权与敏感级别下限；审计表结构版本 2；HTTP 层状态码约定；CLI 增加 `serve-http`、`token new`、`principal list/show`、`audit --auth`。工具清单、结果模式、命令目录不变；stdio 模式行为不变 | 否（新增） | 用户确认（无新增 sudo 命令，目标机侧无变化） |
| 0.5.1 | 2026-12-30 | HTTP 层按独立审核后的实现补充：检查顺序写明；新增 408；拒绝应答关闭连接；重复的 `Authorization`/`Origin` 头与非 http(s) 的 Origin 被拒；10 秒请求头时限；信号与客户端断开时的审计收尾；日志只含固定字段（不写原始路径，未应答记 499）；TLS 1.2 仅 ECDHE+AEAD；来源地址规范化；HTTP 服务器自身的 400/503 不在固定 JSON 之列 | 否（收紧与说明） | 用户确认 |
| 0.7.0 | 2026-12-30 | M5 第一批：新增工具 `list_block_devices`（块设备与未使用的数据盘候选）、`summarize_middleware`（跨主机的中间件部署清单，第一个多主机工具）；`get_disk_usage` 增加可选参数 `path` 与结果字段 `path_lookup`。新增两条普通权限命令 `lsblk -P -b -o …`、`df -PT -B1 -- {path}`。`df` 指定路径只检查拒绝清单，不要求在允许读取的范围内。参数校验支持 `uniqueItems` | 否（新增） | 用户，2026-12-30（批准 M5 第一批；无新增 sudo 命令） |
| 0.7.1 | 2026-12-31 | `summarize_middleware` 文字补充（BE-064 对抗审核后的修正）：某主机连接清单未取到或不完整时该部署的客户端计数为 `null`、不给 `no_clients_observed`，并记缺口；同一地址被多台主机声明时记缺口；每台主机每种软件最多计 256 个实例；合并计算纳入 120 秒时限。记录设计限制：地址表以各主机自报为准。数据结构与示例不变 | 否（原先为 0 的计数在数据缺失时改为 `null`，模式已允许） | 用户，2026-12-31 |
| 0.7.2 | 2026-12-31 | 文字修订（真机测试 F-10）：`path_lookup` 的伪文件系统举例去掉 `proc`；`/proc`、`/sys`、`/dev` 下的路径在拒绝清单内，先返回 `DENIED`。行为未变 | 否 | 用户，2026-12-31 |
| 0.6.0 | 2026-12-30 | 只读账户真机测试（`docs/reports/integration-2026-12-30-m4.md` 第 9 节）后的修正。`get_accounts`：util-linux 2.38 起 `lslogins` 不区分空口令与禁用口令，改为按 `lslogins --version` 判断，不能确定的账户 `password_empty` 为 `null` 并记缺口，不再误报；Debian 系用 `passwd -S -a` 准确判定；`password_last_change` 固定为 `YYYY-MM-DD`；`password_locked` 统一为"不能用口令登录"；新增字段 `password_empty_source`。**新增 1 条 sudo 命令** `passwd -S -a`；**修改 1 条** `lslogins -p -a --export` → `lslogins -p -a --export --time-format=iso`（已装旧模板的目标机须重装） | 否（新增字段；`password_empty` 在新版系统上由错误的 `true` 变为准确值或 `null`） | 用户，2026-12-30（两条 sudo 命令变更逐条批准） |
| 0.4.0 | 2026-12-29 | M3：冻结 8 个工具；命令目录新增 M3 命令表；各工具的解析与判定规则；错误原因 3 项；CLI 以 `evidence` 子命令取代原计划的 `report`；`get_firewall_rules` 更名为 `get_firewall_status`。**新增 3 条 sudo 命令**：`lslogins -p -a --export`、`cvtsudoers -f json /etc/sudoers`、`sshd -T`。防火墙规则与 RHEL 系补丁所需的 sudo 命令未获批准，不包含 | 否 | 用户，2026-12-29（三条 sudo 命令逐条批准） |
| 0.3.2 | 2026-12-29 | 修正 `read_config` 的说明：二进制文件返回 `UNSUPPORTED`（`binary_file`），不是 `content` 为空。仅改说明文字，由 Codex 在 BE-027 中提出 | 否 | Claude |
