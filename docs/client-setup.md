# 安装与客户端接入

读者：在自己的工作站或跳板机上使用 OpsLens 的运维人员。目标机的准备见 [onboarding.md](onboarding.md)。

## 前提

- Python 3.11 或更高
- OpenSSH 客户端 8.0 或更高（`ssh -V`）
- 工作站能直连目标机的 SSH 端口

## 一、安装

```bash
git clone https://github.com/jumpsre/opslens-mcp.git
cd opslens-mcp
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/opslens --help
```

安装只引入一个依赖：`mcp`（MCP 协议 SDK）。

## 二、写配置

配置文件默认位置是 `~/.config/opslens/config.toml`，可用 `--config` 或环境变量 `OPSLENS_CONFIG` 指定其他位置。完整示例见 [config.example.toml](../contracts/examples/config.example.toml)。

```toml
[defaults]
user = "opslens-ro"
identity_file = "~/.ssh/opslens_ro_ed25519"
known_hosts = "~/.config/opslens/known_hosts"
sudo = true                     # 目标机已放置 sudoers 模板

[hosts.app-01]
address = "192.0.2.11"
labels = { env = "prod", system = "orders", dc = "center-a" }
tool_groups = ["inventory", "resources", "processes", "services", "network", "files", "logs", "runtime", "cluster", "security"]
read_paths = ["/etc/nginx", "/opt/orders/conf"]      # 允许读配置的目录
log_paths = ["/var/log/nginx", "/opt/orders/logs"]   # 允许读日志的目录

[hosts.db-01]
address = "192.0.2.40"
labels = { env = "prod", system = "orders", role = "database" }
sensitivity = "restricted"      # 不返回命令行、启动命令、文件内容和日志
sudo = false
```

要点：

- `address` 只能是 IP 地址。
- `labels` 随意定义，模型可以用它筛选主机（例如"检查 system=orders 的所有主机"）。
- `tool_groups` 决定这台主机开放哪些工具。默认是 `inventory`、`resources`、`processes`、`services`、`network`；读配置和目录要加 `files`，读日志、journal 和访问日志统计要加 `logs`，容器清单要加 `runtime`，安全检查要加 `security`，集群取证要加 `cluster`。
- `read_paths`、`log_paths` 是文件和日志工具能访问的目录。不写就读不了任何文件。放行原则和哪些文件永远读不到，见 [onboarding.md](onboarding.md#放行哪些目录)。
- `sensitivity` 三档：`standard`（默认）、`restricted`（不返回命令行、文件内容和日志，只给元数据）、`metadata_only`（只允许主机信息、资源、磁盘、I/O、内核参数、网络配置）。
- 配置文件不含密钥，但**不能被其他用户写入**，否则 OpsLens 拒绝加载：

```bash
chmod 0600 ~/.config/opslens/config.toml
```

配置写错时，命令会指出具体字段，例如 `opslens: Unknown key hosts.app-01.adress`。

## 三、检查每台主机

```bash
.venv/bin/opslens check-host app-01
```

全部通过后再接入客户端。各检查项的含义和处理办法见 [onboarding.md](onboarding.md#五写配置并检查)。

## 四、接入 MCP 客户端

OpsLens 有两种接入方式。本节先讲 stdio：由客户端启动 `opslens serve` 子进程，不监听任何网络端口。连接管理员部署在运维节点上的服务见[下文](#连接运维节点上的服务)，那种方式下本文前三节（安装、写配置、检查主机）都由管理员在运维节点上完成，使用者不需要做。

### Claude Code

```bash
claude mcp add opslens -- /绝对路径/opslens-mcp/.venv/bin/opslens serve
```

配置不在默认位置时，在末尾加 `--config /绝对路径/config.toml`。用 `claude mcp list` 确认已连接。

### 其他支持 MCP 的客户端

在客户端的 MCP 服务配置中加入（字段名以客户端文档为准）：

```json
{
  "mcpServers": {
    "opslens": {
      "command": "/绝对路径/opslens-mcp/.venv/bin/opslens",
      "args": ["serve", "--config", "/绝对路径/config.toml"]
    }
  }
}
```

### 连接运维节点上的服务

管理员按 [deploy-http.md](deploy-http.md) 部署后，会给你两样东西：服务地址和你个人的令牌。令牌等同于你的访问凭据，不要写进共享文档或聊天记录。

Claude Code：

```bash
claude mcp add --transport http opslens https://opslens.ops.example:8443/mcp \
  --header "Authorization: Bearer <你的令牌>"
```

其他支持远程 MCP（Streamable HTTP）的客户端：服务地址填 `https://<主机名>:<端口>/mcp`，并添加请求头 `Authorization: Bearer <你的令牌>`。

- 服务用内部 CA 或自签证书时，客户端所在环境要信任该证书（例如把 CA 证书加入系统信任库，或用客户端提供的方式指定）。不要关闭证书校验。
- 你能看到的主机和工具由管理员按人配置；`list_hosts` 只列出你有权访问的主机。访问范围之外的主机会得到 `DENIED`，与主机不存在的返回相同。
- 令牌丢失或疑似泄露时，立即通知管理员吊销并重新发放。
- 连续多次认证失败后，你所在的来源地址会被临时拒绝几分钟，这期间正确的令牌也不可用。

### 安装 Skills（可选，建议）

Skills 告诉模型按什么流程取证和写报告。Claude Code 中复制到个人或项目的 skills 目录即可：

```bash
mkdir -p ~/.claude/skills
cp -r skills/deployment-verification skills/routine-inspection ~/.claude/skills/
```

## 五、第一次使用

核对部署材料：

> 这是订单系统的部署文档（粘贴或给出文件路径）。请用 deployment-verification 核对 system=orders 的主机，看文档和实际是否一致，报告写到 ./reports/。

日常巡检：

> 用 routine-inspection 巡检 env=prod 的所有主机，关键进程是 nginx 和 java。

交维检查：

> 订单系统准备交维。用 handover-review 检查 system=orders 的主机，应用单元是 orders.service，配置在 /opt/orders/conf，日志在 /opt/orders/logs。出一份给研发的整改方案。

故障排查：

> app-01 上的 orders 服务从今天下午三点左右开始频繁重启。用 troubleshooting 帮我查原因。

安全检查：

> 用 security-baseline 检查 env=prod 的主机，报告写到 ./reports/security/。

架构评估：

> 订单系统部署在 system=orders 的这几台主机上，分属两个机房。用 architecture-review 评估它是不是集群部署、有没有单点。

也可以直接提问，例如"app-01 上 8080 端口是哪个进程在监听？它是怎么启动的？""app-01 现在连着哪些数据库？""哪些账户有免密的 sudo？"

读结果时注意：

- 结论后面的 `E-` 开头的编号是证据编号，可以据此在审计库中追溯。
- 模型说"未能确认""进程未归属"时，通常是该主机没有配置 sudo 规则，或敏感级别不允许返回该信息。这不是故障。
- 配置和日志里的 `[REDACTED]` 是 OpsLens 遮盖的口令，不是文件里原本的内容。
- 模型说某个文件"被拒绝"时，是该目录没有放行或文件属于密钥类。需要的话在配置里放行对应目录后重试。
- 资源数据是采集那一刻的单次采样，不代表趋势。

## 六、审计

每次工具调用都记录在 `~/.local/state/opslens/audit.sqlite`（权限 0600）：谁、哪台主机、哪个工具、什么参数、实际执行了目录中的哪几条命令、结果状态、耗时。不记录命令输出原文。

```bash
.venv/bin/opslens audit --since 2026-01-01
.venv/bin/opslens audit --host app-01 --json
```

核对报告里引用的证据编号：

```bash
.venv/bin/opslens evidence show E-0123456789ab            # 显示当时返回给模型的内容，并校验摘要
.venv/bin/opslens evidence export --out evidence.json --host app-01 --since 2026-01-01
```

`show` 会重新计算内容的摘要并与入库时的值比对，输出 `digest: OK` 或 `digest: MISMATCH`。`export` 生成的文件权限为 0600，不会覆盖已有文件。证据默认只保留 30 天，需要长期留存的报告请及时导出。

- 一次调用有 `START` 和 `END` 两行。被客户端取消或因断开而中断的调用，`END` 的状态是 `CANCELLED`；进程被强制终止时可能只有 `START`。
- 审计默认保留 180 天，证据（返回给模型的同一份已脱敏结果）默认保留 30 天，可在配置的 `[opslens]` 中调整。
- 审计库写不进去时，OpsLens 拒绝执行任何采集。

## 常见问题

| 现象 | 原因与处理 |
|---|---|
| 启动时报 `state_dir is too long for SSH ControlPath` | SSH 连接复用的套接字路径有长度上限。`state_dir` 加上 `/cm` 超过 49 字节时，OpsLens 改用 `$XDG_RUNTIME_DIR/opslens/` 下的目录；该环境变量未设置或目录不安全时就会报这个错误。把 `state_dir` 改短（例如 `~/.local/state/opslens`），或在启动 `opslens serve` 的环境里提供 `XDG_RUNTIME_DIR` |
| `Unsafe config file permissions` | 配置文件可被组或其他用户写入。`chmod 0600` |
| 工具返回 `UNAVAILABLE`，`reason` 为 `host_key` | 主机指纹未登记或已变化。按 [onboarding.md](onboarding.md#四在工作站上登记主机指纹) 重新核对登记，不要绕过 |
| `UNAVAILABLE`，`reason` 为 `auth` | 公钥未下发、账户被锁或私钥路径不对 |
| `list_listeners` 结果里进程为空，`attribution` 不是 `full` | 目标机没有 sudoers 规则。放置模板，或接受这一限制并在配置中写 `sudo = false` |
| 工具返回 `DENIED` | 主机不在配置中、该主机未启用这组工具（`tool_groups`），或敏感级别不允许 |
| `read_config`、`read_log`、`list_directory` 返回 `DENIED` | 路径不在该主机的 `read_paths`/`log_paths` 内，或文件属于密钥类（私钥、`*.key`、名字带 `secret` 等），或是指向放行目录之外的符号链接。前者在配置里放行目录即可；后两者是有意拒绝 |
| 文件工具返回 `PERMISSION_DENIED` | 路径已放行，但只读账户本身没有读权限。由管理员把账户加入相应的组，或调整目录的组权限 |
| `read_journal` 返回 `PERMISSION_DENIED` | 只读账户既不在 `systemd-journal` 组也不在 `adm` 组。见 [onboarding.md](onboarding.md) 第二步 |
| 文件工具返回 `UNSUPPORTED`，原因 `binary_file` | 文件含二进制内容或是压缩文件（如轮转后的 `.gz` 日志），不支持读取 |
| `list_containers` 返回 `UNSUPPORTED` | 主机没装 Docker，或 Docker 版本太旧不支持 `--format json`。不代表主机上没有容器（可能用的是其他运行时） |
| `list_connections` 的 `attribution` 不是 `full` | 没有对应的 sudo 规则，连接归属不到进程 |
| `get_accounts` 的口令状态全是空，`password_status_available` 为 `false` | 没有 `lslogins` 的 sudo 规则（`OL_LOGINS`），或目标机上装的还是旧模板（命令少了 `--time-format=iso`）。此时无法判断是否有空口令账户 |
| `get_accounts` 中部分账户的 `password_empty` 为 `null` | 目标机的 `lslogins` 较新，分不清空口令和禁用口令登录，且 `passwd -S -a` 不可用（没有 `OL_PWSTATUS` 规则，或是 RHEL 系）。`null` 表示不知道，不是"不为空" |
| `get_sudo_rules` 返回 `PERMISSION_DENIED` | 没有 `cvtsudoers` 的 sudo 规则（`OL_SUDOERS`）；返回 `UNSUPPORTED` 说明主机的 sudo 版本低于 1.8.23 |
| `get_sshd_config` 的 `source` 是 `file` | 没有 `sshd -T` 的 sudo 规则（`OL_SSHD`），读的是配置文件原文：没出现的设置不代表关闭 |
| `get_pending_updates` 返回 `UNSUPPORTED` | 主机不是 Debian/Ubuntu，本版本不支持 |
| `summarize_access_log` 返回 `UNSUPPORTED`，原因 `log_format_unsupported` | 日志不是 common/combined 格式（例如 JSON 格式的访问日志） |
| 安全类工具在某台主机返回 `DENIED` | 该主机的 `tool_groups` 没有 `security`，或敏感级别是 `metadata_only` |
| 所有调用都返回 `AUDIT_UNAVAILABLE` | 状态目录或审计库不可写。检查 `~/.local/state/opslens` 的属主和权限 |
| `opslens serve` 提示无法加载 MCP 服务 | 没有在装了依赖的虚拟环境里运行。使用 `.venv/bin/opslens` |
