# OpsLens MCP

让大模型以**只读账户**检查你管理的 Linux 服务器：核对部署材料、巡检、排查、安全检查。模型只能调用一组审核过的只读工具，SSH 凭据不经过模型，每次读取都有审计记录和证据编号。

**状态：v0.2 开发中，M1 已完成。** 目前可用于场景 1（核对部署材料）和场景 3 的基础巡检。尚未发布，尚未在生产环境验收。

## 它解决什么问题

| 场景 | 说明 | 状态 |
|---|---|---|
| 1 核对部署材料 | 研发给的 4A 架构或部署文档，与服务器上实际运行的服务、监听的端口是否一致 | M1 可用 |
| 2 交维整改 | 针对交维问题检查部署环境，给研发出整改方案 | M2 |
| 3 日常巡检 | 资源利用率、磁盘、失败的服务、关键进程 | M1 可用（集群状态、访问情况在 M3） |
| 4 故障排查 | 只读查看日志、进程、配置 | M2 |
| 5 安全检查 | 账户、sudo、sshd、防火墙、补丁 | M3 |

## 只读是怎么保证的

不依赖模型"听话"，而是三层硬约束：

1. **工具面没有写动作。** 没有执行任意命令的入口，模型不能提供主机地址、用户名或命令文本，只能给 `host_id` 和类型化参数。
2. **命令目录是固定的。** 能在目标机上执行的全部命令列在 [contracts/catalog.md](contracts/catalog.md)，每条都是写死的参数数组，不含管道和重定向。实现与这份清单的一致性由测试强制。
3. **目标机账户本身没有写权限。** 一个无特权的专用账户；唯一的 sudo 规则是 `ss -H -lntup`（用于把端口归属到进程），见 [deploy/sudoers.d/opslens-ro](deploy/sudoers.d/opslens-ro)。

目标机上不安装任何组件，不常驻进程，不开端口。

## 快速开始

1. **目标机接入**（管理员）：建账户、下发公钥、放置 sudoers。见 [docs/onboarding.md](docs/onboarding.md)。
2. **安装并接入 MCP 客户端**（运维工作站）：见 [docs/client-setup.md](docs/client-setup.md)。

```bash
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/opslens check-host app-01      # 接入检查
.venv/bin/opslens serve                  # 由 MCP 客户端以 stdio 拉起，通常不手工运行
.venv/bin/opslens audit --since 2026-01-01
```

## 工具

| 工具 | 用途 |
|---|---|
| `list_hosts` | 授权主机清单及标签，不连接主机 |
| `get_host_facts` | 发行版、内核、运行时长、虚拟化、时间同步、网卡地址 |
| `get_resource_usage` | CPU（采样）、负载、内存、交换 |
| `get_disk_usage` | 全部真实文件系统的空间与 inode |
| `list_processes` | 进程列表，命令行中的口令被遮盖 |
| `list_services` | systemd 服务状态与是否开机自启 |
| `get_service_detail` | 单个服务的启动命令、运行账户、重启策略、限制；环境变量只给名称 |
| `list_listeners` | 监听端口及其所属进程、用户、systemd 单元 |

每个结果都带 `evidence_id`、采集时间，以及 `partial` 和 `gaps`（没取到什么、为什么）。契约见 [contracts/](contracts/tools.json)。

## Skills

[skills/](skills/) 下是给模型的分析流程，告诉它按什么顺序取证、怎么对照、报告怎么写：

- [deployment-verification](skills/deployment-verification/SKILL.md)：部署材料核对
- [routine-inspection](skills/routine-inspection/SKILL.md)：日常巡检

## 当前限制

- **脱敏是尽力而为。** 命令行中的口令按模式遮盖，无法保证识别所有写法。工具结果会进入你的 MCP 客户端所用的大模型；敏感主机请设为 `sensitivity = "restricted"`（不返回命令行）或 `"metadata_only"`。
- **只在 Ubuntu 24.04 上用真实输出验证过。** CentOS 7、RHEL 8/9 系的解析基于合成样例，未在真机验证。
- **sudo 成功的路径未在真机验证。** 开发机没有免密 sudo 规则；`check-host` 对 `sudo -l` 输出的解析同样未在真实目标机验证（解析失败会判为不通过）。
- **看不到出站连接和日志。** 依赖关系、配置内容、日志在 M2。
- **不能确认集群状态。** M3。
- **协议层的畸形请求不入审计。** 参数不是对象、工具名不是字符串这类请求由 MCP SDK 直接拒绝，到不了审计；它们不会执行任何命令。
- **被中断的调用在审计中只有 START 没有 END。** 客户端取消或断开时如此，表示该调用未完成。
- 目标机须是使用 systemd 的 Linux，且工作站能直连其 SSH 端口。

## 文档

| 想了解 | 看这里 |
|---|---|
| 设计与决策 | [docs/spec/01-overview.md](docs/spec/01-overview.md) |
| 架构 | [docs/spec/06-architecture.md](docs/spec/06-architecture.md) |
| 安全模型与残余风险 | [docs/spec/12-security.md](docs/spec/12-security.md) |
| 工具契约与错误码 | [docs/spec/09-api-contracts.md](docs/spec/09-api-contracts.md)、[contracts/errors.md](contracts/errors.md) |
| 里程碑 | [docs/spec/13-milestones.md](docs/spec/13-milestones.md) |
| 开发与测试命令 | [docs/spec/16-build-ci-release.md](docs/spec/16-build-ci-release.md) |

`docs/01-scope.md` 至 `docs/10-runbook.md` 是 v0.1 的设计文档，已被 `docs/spec/` 取代，保留作参考。
