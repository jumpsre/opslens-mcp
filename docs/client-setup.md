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

[hosts.db-01]
address = "192.0.2.40"
labels = { env = "prod", system = "orders", role = "database" }
sensitivity = "restricted"      # 不返回命令行和启动命令
sudo = false
```

要点：

- `address` 只能是 IP 地址。
- `labels` 随意定义，模型可以用它筛选主机（例如"检查 system=orders 的所有主机"）。
- `sensitivity` 三档：`standard`（默认）、`restricted`（不返回命令行）、`metadata_only`（只允许主机信息、资源、磁盘）。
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

OpsLens 以 stdio 方式运行：由客户端启动 `opslens serve` 子进程，不监听任何网络端口。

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

也可以直接提问，例如"app-01 上 8080 端口是哪个进程在监听？它是怎么启动的？"

读结果时注意：

- 结论后面的 `E-` 开头的编号是证据编号，可以据此在审计库中追溯。
- 模型说"未能确认""进程未归属"时，通常是该主机没有配置 sudo 规则，或敏感级别不允许返回该信息。这不是故障。
- 资源数据是采集那一刻的单次采样，不代表趋势。

## 六、审计

每次工具调用都记录在 `~/.local/state/opslens/audit.sqlite`（权限 0600）：谁、哪台主机、哪个工具、什么参数、实际执行了目录中的哪几条命令、结果状态、耗时。不记录命令输出原文。

```bash
.venv/bin/opslens audit --since 2026-01-01
.venv/bin/opslens audit --host app-01 --json
```

- 一次调用有 `START` 和 `END` 两行。只有 `START` 表示调用被中断（客户端取消或断开）。
- 审计默认保留 180 天，证据（返回给模型的同一份已脱敏结果）默认保留 30 天，可在配置的 `[opslens]` 中调整。
- 审计库写不进去时，OpsLens 拒绝执行任何采集。

## 常见问题

| 现象 | 原因与处理 |
|---|---|
| `Unsafe config file permissions` | 配置文件可被组或其他用户写入。`chmod 0600` |
| 工具返回 `UNAVAILABLE`，`reason` 为 `host_key` | 主机指纹未登记或已变化。按 [onboarding.md](onboarding.md#四在工作站上登记主机指纹) 重新核对登记，不要绕过 |
| `UNAVAILABLE`，`reason` 为 `auth` | 公钥未下发、账户被锁或私钥路径不对 |
| `list_listeners` 结果里进程为空，`attribution` 不是 `full` | 目标机没有 sudoers 规则。放置模板，或接受这一限制并在配置中写 `sudo = false` |
| 工具返回 `DENIED` | 主机不在配置中、该主机未启用这组工具，或敏感级别不允许 |
| 所有调用都返回 `AUDIT_UNAVAILABLE` | 状态目录或审计库不可写。检查 `~/.local/state/opslens` 的属主和权限 |
| `opslens serve` 提示无法加载 MCP 服务 | 没有在装了依赖的虚拟环境里运行。使用 `.venv/bin/opslens` |
