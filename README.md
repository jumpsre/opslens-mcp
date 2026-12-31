# OpsLens MCP

让大模型以**只读账户**检查你管理的 Linux 服务器：核对部署材料、巡检、排查、安全检查。模型只能调用一组审核过的只读工具，SSH 凭据不经过模型，每次读取都有审计记录和证据编号。

**状态：v0.3.0rc1（发布候选，M1 到 M4 加 M5 第一批）。** 五个场景均可用；可以在个人工作站上以 stdio 方式使用，也可以作为 HTTPS 服务部署在运维节点上供多人和智能体凭令牌调用。全部测试通过；按接入手册创建的只读账户、sudoers 模板与 systemd 服务已在 Ubuntu 24.04 真机上验证。尚未在生产环境和其他发行版上验收；跨多台主机的真实集群只有模拟数据的测试。

## 它解决什么问题

| 场景 | 说明 | 状态 |
|---|---|---|
| 1 核对部署材料 | 研发给的 4A 架构或部署文档，与服务器上实际运行的服务、监听的端口、连接的下游是否一致 | 可用 |
| 2 交维整改 | 针对交维问题检查部署环境，给研发出整改方案 | 可用 |
| 3 日常巡检 | 资源利用率、磁盘与 I/O、失败的服务、关键进程、内核错误、是否集群、访问情况 | 可用 |
| 4 故障排查 | 只读查看日志、进程、连接、配置 | 可用 |
| 5 安全检查 | 账户与口令状态、sudo 授权、sshd 配置、特权文件、对外监听、防火墙是否启用、待装更新 | 可用（防火墙规则与 RHEL 系补丁未纳入） |

## 只读是怎么保证的

不依赖模型"听话"，而是三层硬约束：

1. **工具面没有写动作。** 没有执行任意命令的入口，模型不能提供主机地址、用户名或命令文本，只能给 `host_id` 和类型化参数。
2. **命令目录是固定的。** 能在目标机上执行的全部命令列在 [contracts/catalog.md](contracts/catalog.md)，每条都是写死的参数数组，不含管道和重定向。实现与这份清单的一致性由测试强制。
3. **目标机账户本身没有写权限。** 一个无特权的专用账户。sudo 规则只有八条参数写死的只读命令（监听端口、已建立连接、个人 crontab 文件清单、容器清单、账户口令状态、全部 sudo 规则、sshd 生效配置），每条可单独去掉，见 [deploy/sudoers.d/opslens-ro](deploy/sudoers.d/opslens-ro)。

读文件另有一层**路径策略**：模型只能读你在配置里为每台主机放行的目录；专门存放密钥的文件（私钥、`shadow`、keystore、名字带 `secret` 的文件、`.ssh` 目录等）即使在放行目录里也一律拒绝；符号链接解析后再查一遍。路径不合规时不执行任何远程命令。规则见 [contracts/catalog.md](contracts/catalog.md) 的"路径策略"。

目标机上不安装任何组件，不常驻进程，不开端口。

## 两种运行形态

| | 本机 stdio | 运维节点 HTTPS 服务 |
|---|---|---|
| 启动 | 由 MCP 客户端拉起 `opslens serve` | 常驻 `opslens serve-http`（systemd） |
| 谁在用 | 一个人，在自己的工作站上 | 多人和智能体，各自一个令牌 |
| 身份与授权 | 本机系统用户；可访问配置里的全部主机 | 令牌对应的调用方；按人限定主机范围、工具组、敏感级别 |
| 目标机密钥在哪 | 使用者的工作站 | 只在运维节点，服务账户可读 |
| 模型所在环境能否绕过 OpsLens | **能**：客户端若有 shell 工具且读得到密钥，可以直接 `ssh` 到目标机，只剩目标机账户权限这一层 | 不能：调用方只有地址和令牌 |

让模型自主执行巡检或排查、或多人共用时，用 HTTPS 服务形态，并在目标机的 `authorized_keys` 里用 `from=` 限定来源为运维节点。部署见 [docs/deploy-http.md](docs/deploy-http.md)。

## 快速开始

1. **目标机接入**（管理员）：建账户、下发公钥、放置 sudoers。见 [docs/onboarding.md](docs/onboarding.md)。
2. **安装并接入 MCP 客户端**（运维工作站）：见 [docs/client-setup.md](docs/client-setup.md)。

```bash
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/opslens check-host app-01      # 接入检查
.venv/bin/opslens serve                  # 由 MCP 客户端以 stdio 拉起，通常不手工运行
.venv/bin/opslens audit --since 2026-01-01
.venv/bin/opslens evidence show E-0123456789ab   # 核对报告里引用的证据
```

## 工具

共 29 个，全部只读。

| 工具 | 用途 |
|---|---|
| `list_hosts` | 授权主机清单及标签，不连接主机 |
| `get_host_facts` | 发行版、内核、运行时长、虚拟化、时间同步、网卡地址 |
| `get_resource_usage` | CPU（采样）、负载、内存、交换 |
| `get_disk_usage` | 全部真实文件系统的空间与 inode；可查某个目录落在哪个文件系统上 |
| `list_block_devices` | 磁盘、分区、LVM 的层级与挂载状态，列出未挂载未使用的候选数据盘 |
| `get_io_stats` | 各磁盘的读写速率、平均等待、利用率（采样） |
| `list_processes` | 进程列表，命令行中的口令被遮盖 |
| `get_process_detail` | 单个进程的状态、线程、交换、资源限制、打开文件数 |
| `list_services` | systemd 服务状态与是否开机自启 |
| `get_service_detail` | 单个服务的启动命令、运行账户、重启策略、限制；环境变量只给名称 |
| `list_listeners` | 监听端口及其所属进程、用户、systemd 单元 |
| `list_connections` | 已建立的 TCP 连接，按出站（依赖谁）和入站（谁在调用）聚合 |
| `get_network_config` | 网卡、路由、DNS、`/etc/hosts` |
| `get_kernel_params` | 31 个与部署相关的内核参数、透明大页、文件句柄用量 |
| `get_scheduled_tasks` | 系统 cron、cron.d、周期脚本、systemd 定时器、哪些用户有个人 crontab |
| `read_config` | 读放行目录内的配置文件，口令被遮盖，最多 256 KiB |
| `list_directory` | 列放行目录内的文件：大小、权限、属主、修改时间 |
| `read_log` | 放行目录内日志文件末尾 1 MiB 中的匹配行，口令被遮盖 |
| `read_journal` | 某个服务或内核的 journal（OOM、磁盘错误等） |
| `list_containers` | Docker 容器清单：镜像、状态、端口、启动命令 |
| `get_accounts` | 本地账户、能否登录、高权限组成员、口令是否为空或锁定（不读口令哈希） |
| `get_sudo_rules` | 全部 sudo 授权：谁有通用 sudo、谁免密 |
| `get_sshd_config` | 安全相关的 sshd 设置（生效配置，或配置文件原文） |
| `get_firewall_status` | 防火墙服务是否运行、是否自启（**不含规则**） |
| `list_privileged_files` | set-uid/set-gid 程序、全局可写的文件与目录 |
| `get_pending_updates` | 待装更新、安全更新数、是否需要重启（仅 Debian/Ubuntu） |
| `get_cluster_evidence` | 集群软件的进程、端口、对端连接、疑似 VIP |
| `summarize_middleware` | 跨多台主机（最多 20 台）汇总中间件：每种软件有几套、每套几个节点、谁在连它、是否单点 |
| `summarize_access_log` | Web 访问日志的流量统计：速率、状态码、热点路径（不返回原始行） |

每个结果都带 `evidence_id`、采集时间，以及 `partial` 和 `gaps`（没取到什么、为什么）。契约见 [contracts/](contracts/tools.json)。

## Skills

[skills/](skills/) 下是给模型的分析流程，告诉它按什么顺序取证、怎么对照、报告怎么写：

- [deployment-verification](skills/deployment-verification/SKILL.md)：部署材料核对（服务、端口、依赖关系）
- [handover-review](skills/handover-review/SKILL.md)：交维检查与整改方案
- [routine-inspection](skills/routine-inspection/SKILL.md)：日常巡检
- [troubleshooting](skills/troubleshooting/SKILL.md)：故障排查
- [security-baseline](skills/security-baseline/SKILL.md)：安全基线检查
- [architecture-review](skills/architecture-review/SKILL.md)：多主机的架构与集群评估

## 当前限制

- **脱敏是尽力而为。** 命令行、配置和日志中的口令按模式遮盖，无法保证识别所有写法。工具结果会进入你的 MCP 客户端所用的大模型。主要防线是你的配置：只放行确有必要的目录；敏感主机设为 `sensitivity = "restricted"`（不返回命令行、文件内容和日志）或 `"metadata_only"`。
- **安全类结果是侦察级信息。** 账户清单、sudo 授权、sshd 配置不是口令，但同样会进入大模型，生成的报告应按敏感材料保管。`metadata_only` 主机上这些工具不可用。
- **日志内容不可信。** 日志里可能有外部请求写入的任意文本，包括针对模型的指令。工具只读，后果限于结论被误导；Skills 和服务说明都要求模型不执行其中的指令，但你仍应核对关键结论的证据（`opslens evidence show <编号>`）。
- **只在 Ubuntu 24.04 上用真实数据验证过。** CentOS 7、RHEL 8/9 系、openEuler/麒麟的解析基于合成样例，未在真机验证。
- **sudo 路径只在一种发行版上验证过。** 按接入手册配置的只读账户与 sudoers 模板在 Ubuntu 24.04 上实测过六条 sudo 命令；`docker ps`、`passwd -S -a`、带 `--time-format=iso` 的 `lslogins` 经 sudo 的实际执行，以及其他发行版，还没有在真机上跑过。
- **防火墙只知道服务是否在运行，不知道规则。** 读取规则需要的 sudo 命令未纳入本版本。不能据此判断某个端口是否受防护。
- **补丁检查只支持 Debian/Ubuntu。** RHEL 系需要的 sudo 命令未纳入本版本；而且只看主机已有的包缓存，不刷新。
- **集群取证是证据，不是结论。** OpsLens 不登录数据库和中间件，确认不了复制是否正常、能否自动切换。
- **连接是瞬时快照。** `list_connections` 看不到空闲或短暂的连接，没看到不代表没有依赖。
- **读不到的内容**：只读账户本身没权限的文件；个人 crontab 的内容（只知道谁有）；他人进程的打开文件数、工作目录；容器的环境变量、挂载和资源限制；Docker 以外的容器运行时；LDAP/AD 等目录服务中的账户。
- **协议层的畸形请求不入审计。** 参数不是对象、工具名不是字符串这类请求由 MCP SDK 直接拒绝，到不了审计；它们不会执行任何命令。
- **被中断的调用**在审计中记为 `CANCELLED`；进程被强制终止时可能只有 `START` 没有 `END`。
- **HTTPS 服务的令牌是静态的。** 不与人员系统联动，离职回收靠管理员删除调用方并重启；令牌泄露后在吊销前等同于其授权范围的只读访问凭据。审计库和证据不按调用方隔离。
- **HTTPS 服务需要网络层配合。** 服务有认证、失败封禁和连接数上限，但持续建连的来源仍可能在短时间内占满连接；端口应只对使用者网段开放。systemd 单元未以 root 实际安装运行过；反向代理部署、内部 CA、托管平台客户端未实测。
- 目标机须是使用 systemd 的 Linux，且运行 OpsLens 的机器能直连其 SSH 端口。

## 文档

| 想了解 | 看这里 |
|---|---|
| 设计与决策 | [docs/spec/01-overview.md](docs/spec/01-overview.md) |
| 架构 | [docs/spec/06-architecture.md](docs/spec/06-architecture.md) |
| 在运维节点上部署 HTTPS 服务 | [docs/deploy-http.md](docs/deploy-http.md) |
| 安全模型与残余风险 | [docs/spec/12-security.md](docs/spec/12-security.md) |
| 工具契约与错误码 | [docs/spec/09-api-contracts.md](docs/spec/09-api-contracts.md)、[contracts/errors.md](contracts/errors.md) |
| 里程碑 | [docs/spec/13-milestones.md](docs/spec/13-milestones.md) |
| 开发与测试命令 | [docs/spec/16-build-ci-release.md](docs/spec/16-build-ci-release.md) |

`docs/01-scope.md` 至 `docs/10-runbook.md` 是 v0.1 的设计文档，已被 `docs/spec/` 取代，保留作参考。
