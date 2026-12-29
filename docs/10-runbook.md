# 10 · v0.1 试点操作手册

> **v0.1 设计，已被 [docs/spec/](spec/01-overview.md) 取代。** 本文描述的是每台目标机部署采集器的方案，其中的命令、文件和工具名在 v0.2 中多数已不存在，仅作参考。

## 运行边界

先在两台无生产数据的测试 VM 验证。目标机使用 Linux 和 Python 3.11+ 标准库。网关及分析机需要 Python 3.11+、虚拟环境和项目依赖，网关另需 /usr/bin/ssh。Ubuntu 24.04 适用。系统 Python 低于要求时另行安装受管版本并检查采集器首行解释器路径。

### 1. 本地演示

在项目根目录运行。离线演示只依赖 Python 标准库，MCP 与完整测试需先安装依赖。

```bash
umask 077
mkdir -p reports
python3 -m opslens.cli demo examples/demo.json > reports/a.json
python3 -m opslens.cli report reports/a.json > reports/a.md
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
python -m unittest discover -s tests -v
```

演示 MCP 可在客户端配置 stdio 命令为虚拟环境中的 opslens，参数为 demo、演示 JSON 绝对路径、--stdio。此入口只有本地模拟数据。切勿把生产密钥交给客户端。

### 2. 目标机（管理员独立执行）

1. 参照 [只读控制](04-enforcement.md) 创建无特权 ai-audit 用户。确保系统允许该用户公钥认证，禁用密码登录，登录 shell 为 /bin/sh。准备 root 持有的家目录、授权密钥路径及 /usr/local/libexec。
2. 用 install -o root -g root -m 0755 opslens/collector.py /usr/local/libexec/opslens-collect 安装。将 [示例配置](../examples/collector.json) 放到 /etc/opslens/collector.json，root 持有，专用组只读。字段路径是由键名组成的数组，源文件必须是可信目录内的小型普通 JSON 文件。示例源文件结构如下。

```json
{"database":{"server":"192.0.2.40:5432"}}
```

3. 服务键和端点别名只能使用小写字母开头、最长 48 字符的字母数字、下划线和短横线。端点采用规范 IP 加冒号和十进制端口。IPv6 使用压缩地址，无方括号。只有映射到允许别名的地址会出现在 TCP 快照中。配置依赖无法映射时整个动作失败。
4. 禁止为了读取配置开放密钥或整个目录。优先由管理员提供只含允许字段的 JSON 摘要。路径逐级拒绝符号链接，但未检测所有跨挂载情况。只允许管理员控制的独立采集目录，禁止用户挂载。不要配置 /proc、/sys、/dev 等虚拟文件作为业务源。
5. 将专用公钥以 restrict 和来源限制写入 /etc/ssh/ai-keys/ai-audit。将 [Match 片段](../deploy/sshd.match) 审核后置于 sshd_config 末尾，按第 04 章检查再重载。确认目标机不允许端口转发和交互终端。部署本机强制策略并独立验收后再扩大范围。

### 3. 网关

在干净网关由管理员安装，应用代码、虚拟环境和配置归 root，服务账户 opslens 无登录权限。先创建该账户、/etc/opslens 和 0700 的 /var/lib/opslens 状态目录。以下路径与 service 示例一致。

```bash
python3 -m venv /opt/opslens/venv
/opt/opslens/venv/bin/python -m pip install .
```

复制 [网关模板](../examples/gateway.json)，更新资产 IP、端口、故障域和服务别名。每个角色只登记所需动作和主机。当前权限粒度为主体、主机、动作，服务及端点列表按主机共享。不同数据敏感级别使用独立网关实例。authority 与 audience 使用客户端实际访问的主机名和端口。

- 客户端令牌由可信管理环境生成，例如 secrets.token_urlsafe(32)。通过受控渠道交给客户端。网关只保存其 UTF-8 字节的 SHA-256 十六进制摘要。expires 是 UTC Unix 秒，建议按任务短期签发。空摘要及过期模板不能访问。
- 开始试点前设置每个主体独立的令牌，禁止共享。配置变更后更新 version 并重启以撤销旧授权。当前使用静态摘要与到期时间，未实现 OAuth 发现或自动轮换。
- 放置服务端 TLS 证书及密钥，证书 SAN 应与访问域名匹配。服务账户仅能读取所需文件。SSH 私钥归服务用户，权限 0400。SSH 主机指纹通过可信管理通道核对后写入 known_hosts，非标准端口采用 [地址]:端口。
- 复核 [systemd 单元](../deploy/opslens.service) 的内侧监听地址。安装后在网关执行 systemd-analyze verify /etc/systemd/system/opslens.service。确认可执行文件存在、权限正确，再由管理员加载启动。默认 CLI 仅监听回环地址。
- SQLite 保存脱敏证据和审计。单机文件不防网关管理员篡改。按数据保留要求导出独立审计、备份和清理，监控磁盘。服务本身不自动清理。失败请求返回错误代码，START 无结束记录时检查进程中断。

### 4. 分析机

使用支持远程 MCP 的客户端，端点为 https://mcp.example:8443/mcp，使用受信 CA 和 Authorization Bearer。用环境变量或托管密钥配置客户端，不在仓库保存令牌。仅授权必要工具。可安装 [架构评估 Skill](../skills/architecture-review/SKILL.md)。

以下命令由受信任启动器注入 OPSLENS_TOKEN 后运行。限制输出目录权限。日期不同的快照分别保存。

```bash
umask 077
mkdir -p reports
opslens capture https://mcp.example:8443/mcp orders --ca /etc/opslens/ca.crt > reports/current.json
opslens report reports/current.json > reports/current.md
# 已有同一范围的上期快照时
opslens report reports/current.json --previous reports/previous.json > reports/diff.md
```

每次快照调用一次 list_hosts，每台主机再调用 7 次。默认每主体每分钟 120 次，19 台需 134 次，按系统分组或在容量评估后调整 per_minute。失败项标记缺失，不能作为服务下线依据。离线报告只读取可信快照，文件本身不随令牌失效而撤销。任务结束后清理分析区。

### 5. 当前实现范围

- 十个工具包含第 05 章五个基础项，加 get_service_status、list_listeners、get_cpu_info、get_memory_info、get_disk_info。服务列表来自登记，实际状态需单独查询。连接来自当前网络命名空间的 TCP 快照。
- 报告提供 Mermaid、证据索引、共享域提示和两期上游与负载变化。BA、DA 仍需人工资料，未实现自动评分、Prometheus 历史接入、容器内发现、全量日志检索或 Office 导出。
- 网关以单进程运行。默认最多 5 个并发采集、单调用 15 秒、SSH 返回 1 MiB。没有跨实例限流、全自动隔离环境部署或通用 AppArmor 配置。现场网络与访问策略须单独按 [验收表](09-acceptance.md) 验证。
