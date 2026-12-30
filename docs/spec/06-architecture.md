<!-- ccx-template: 06 | 档位: M L | 可跳过：S 档单模块工具 -->
# 06 系统架构

## 上下文图
```mermaid
flowchart TB
  subgraph WS[运维工作站]
    client[MCP 客户端 + 大模型 + Skills]
    subgraph OL[OpsLens 进程]
      server[MCP 服务层 server.py]
      gw[网关核心 gateway.py]
      policy[策略 policy.py]
      catalog[命令目录 catalog/]
      redact[脱敏 redact.py]
      exec[SSH 执行器 executor.py]
    end
    db[(SQLite 审计与证据)]
    cfg[主机清单与策略 TOML]
    key[SSH 私钥 + known_hosts]
    report[本地报告目录]
  end
  subgraph T[目标机]
    acct[只读账户 opslens-ro]
    sudo[sudoers 精确白名单]
    sys[系统工具 ss / systemctl / journalctl / proc]
  end
  client -->|stdio| server --> gw
  gw --> policy --> cfg
  gw --> catalog
  gw --> exec -->|OpenSSH 公钥认证| acct
  acct --> sys
  acct -->|sudo -n 固定命令| sudo --> sys
  exec --> key
  gw --> redact
  gw --> db
  client --> report
```

## 方案对比
| 方案 | 复杂度 | 性能 | 运维成本 | 风险 | 结论 |
|---|---|---|---|---|---|
| A 每机部署固定采集器 + ForceCommand（初版） | 目标机侧高 | 好 | 高：每机装采集器、配置、AppArmor；加检查项要全量重发 | 目标机侧强制最严；但只能返回预登记内容，发现不了未知端口和进程 | M4 作为高敏主机可选模式 |
| B 免部署：网关侧命令目录，经 SSH 以只读账户执行 | 中 | 每次调用一次 SSH 握手，后续可用连接复用 | 低：账户 + 公钥 + 一份 sudoers | 只读性依赖账户权限和 sudoers 写得严；目录在网关侧，网关失陷则目录失效，但权限仍被账户限制 | **采用** |
| C 给模型一个只读账户的通用 shell | 低 | 好 | 低 | 普通账户仍可写满磁盘、耗尽资源、横向连接、读取全局可读的密钥；无法审计意图 | 否决 |
| D 对接现有监控/CMDB，不登录主机 | 低 | 好 | 低 | 看不到配置、日志、实际监听，满足不了场景 1、2、4、5 | 作为后续补充数据源 |

## 命令目录的工作方式
目录是核心。每个条目是一段 Python 声明：

| 字段 | 含义 |
|---|---|
| `id` | 条目名，如 `net.listeners` |
| `argv` | 参数数组模板，如 `["ss", "-H", "-lntup"]`；占位符只能填入已校验的参数 |
| `params` | 每个参数的类型约束：枚举、整数范围、正则、或"策略内路径" |
| `privilege` | `user` 或 `sudo`；`sudo` 时执行 `sudo -n` 加同一 argv，必须与 sudoers 模板逐字一致 |
| `timeout_s`、`max_bytes` | 远端 `timeout` 时长与输出上限 |
| `parser` | 把输出解析成结构化结果的函数 |
| `content` | 输出是否含自由文本（配置、日志、命令行），决定走哪一级脱敏 |

渲染规则：每个参数先校验再 `shlex.quote`，拼成**单条**命令交给 SSH；不含管道、重定向、子 shell、`;`、`&&`。过滤、排序、取前 N 都在网关侧对输出做。一个 MCP 工具可以对应一个或多个目录条目（例如 `list_listeners` 先尝试 sudo 版本，被拒后退到普通版本并标 `partial`）。

## 模块划分
| 模块 | 职责 | 归属 | 代码目录 | 依赖 |
|---|---|---|---|---|
| 配置与策略 | 读取 TOML 主机清单；主机/工具/路径前缀/敏感级别授权判定 | Codex | `opslens/config.py`、`opslens/policy.py` | 标准库 |
| 命令目录 | 目录条目定义、参数校验、命令渲染 | Codex | `opslens/catalog/` | 标准库 |
| 解析器 | 各命令输出 → 结构化数据；附各发行版样例 | Codex | `opslens/parsers/`、`tests/fixtures/` | 标准库 |
| SSH 执行器 | 加固的 OpenSSH 子进程、超时、输出上限、单主机串行 | Codex | `opslens/executor.py` | 系统 ssh |
| 脱敏 | 路径拒绝清单；键值、URL 凭据、私钥块、令牌、命令行口令的遮盖 | Codex | `opslens/redact.py` | 标准库 |
| 审计与证据 | SQLite 表结构、先写后执行、保留期清理 | Codex | `opslens/audit.py` | sqlite3 |
| 网关核心 | 串起校验 → 审计 → 执行 → 解析 → 脱敏 → 证据的调用链；错误码 | Codex | `opslens/gateway.py` | 以上全部 |
| MCP 服务层 | 工具注册、名称/说明/参数模式（模型看到的界面）、stdio 启动 | Claude | `opslens/server.py` | `mcp` |
| CLI | `serve`、`check-host`、`audit`、`report` | Codex（`check-host`/`audit`）、Claude（`serve` 接线） | `opslens/cli.py` | — |
| 报告 | 证据快照 → Markdown 报告（沿用并扩展初版） | Codex | `opslens/report.py` | 标准库 |
| 契约 | 工具清单、参数与结果 JSON Schema、错误码 | Claude | `contracts/` | — |
| Skills | 五个场景的分析流程与报告模板 | Claude | `skills/` | — |
| 目标机接入材料 | sudoers 模板、账户创建说明、接入与撤销手册 | Claude | `deploy/`、`docs/` | — |

本项目没有图形前端。ccx 分工中"前端"对应为**模型看到的界面**：工具说明、契约、Skills、文档，由 Claude 负责；其余实现由 Codex 负责。

## 工具面规划
控制在约 25 个以内，避免工具过多影响模型选择。带 ★ 的进入 M1。

| 域 | 工具 | 说明 |
|---|---|---|
| 资产 | `list_hosts` ★、`get_host_facts` ★ | 发行版、内核、运行时长、虚拟化、时间同步 |
| 资源 | `get_resource_usage` ★、`get_disk_usage` ★、`get_io_stats` | CPU/内存/交换/负载；全部挂载点含 inode |
| 进程与服务 | `list_processes` ★、`get_process_detail`、`list_services` ★、`get_service_detail` ★ | 进程按 CPU/内存排序；systemd 单元运行、失败、自启状态与单元文件 |
| 网络 | `list_listeners` ★、`list_connections`、`get_network_config` | 监听归属进程；连接按对端聚合；网卡、路由、DNS |
| 配置与文件 | `read_config`、`list_directory`、`get_kernel_params`、`get_scheduled_tasks` | 限策略内路径；sysctl 与 limits；cron 与 timer |
| 日志 | `read_journal`、`read_log`、`summarize_access_log` | 限时间窗与行数；访问日志只出统计 |
| 运行环境 | `list_containers`、`get_runtime_info` | 容器清单；Java/Nginx 等运行参数 |
| 集群取证 | `get_cluster_evidence` | keepalived、nginx upstream、Redis/MySQL 复制、etcd 等的进程与配置证据 |
| 安全 | `get_accounts`、`get_sudo_rules`、`get_sshd_config`、`get_firewall_rules`、`list_privileged_files`、`get_pending_updates` | 只返回事实，不返回口令哈希或私钥 |

## 关键设计决策（ADR 摘要）
| ID | 决策 | 背景 | 后果 |
|---|---|---|---|
| ADR-01 | 只读边界由操作系统账户保证，命令目录是第二层 | 免部署后目标机侧没有强制命令 | 账户必须无写权限组、无通用 sudo；接入检查要验证这一点 |
| ADR-02 | sudoers 不授权任何带通配符的命令，也不授权 `cat`/`find` 等通用读取程序 | sudoers 通配符会跨参数匹配，`cat /etc/*` 可被扩展成读任意文件 | 需 root 才能读的文件只能按主机逐个写死路径授权，或由管理员调整文件组权限；读不到的标缺证 |
| ADR-03 | 核心模块不依赖 `mcp`，传输无关 | Codex 沙箱无网络；后续要加 HTTPS | 核心可用标准库测试；M4 加传输不动核心 |
| ADR-04 | 结果解析在网关侧，目标机只跑单条命令 | 禁管道和子 shell | 输出量可能偏大，靠 `max_bytes` 和命令自身的限定参数控制 |
| ADR-05 | 脱敏失败即拒绝，解析失败则降级 | 泄密不可逆，解析问题可人工判断 | 解析失败时返回脱敏后的原文片段并标 `partial` |
| ADR-06 | 沿用初版的 OpenSSH 子进程加固参数、审计先行、证据编号 | 初版这部分设计正确 | 直接重构复用 |
| ADR-07 | 配置由 JSON 改为 TOML | 主机清单需手工维护和注释 | 初版示例配置需迁移 |
| ADR-08 | 容器信息只走 sudoers 写死的 `docker ps` 类命令，不把账户加入 docker 组 | docker 组等同 root | `docker inspect` 输出含环境变量，必须过脱敏；M2 再做 |

## 部署视图
- **工作站**：一个 `opslens serve` 进程，由 MCP 客户端以 stdio 拉起，不监听任何端口。读 `~/.config/opslens/config.toml`；审计库在 `~/.local/state/opslens/audit.sqlite`（权限 0600）；SSH 私钥和 `known_hosts` 路径在配置中指定，私钥权限由 OpenSSH 检查。
- **目标机**：账户 `opslens-ro`（无口令登录、无附加写权限组）、`authorized_keys` 中一条带 `restrict` 选项的公钥、`/etc/sudoers.d/opslens-ro`。不常驻进程、不开端口。
- **外部服务**：无。大模型由 MCP 客户端连接，不经 OpsLens。
