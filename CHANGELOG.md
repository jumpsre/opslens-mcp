# Changelog

## 0.3.0rc1（2026-12-31，发布候选）

### M5 第一批：交维整改取证（契约 v0.7.2）
- 新工具 `list_block_devices`：磁盘、分区、LVM 的层级与状态，`unused_candidates` 列出未挂载、未被使用、不小于 1 GiB 的设备。
- `get_disk_usage` 新增可选参数 `path`：返回该目录所在的文件系统，以及它是否落在系统盘上。
- 新工具 `summarize_middleware`：一次调用查看最多 20 台主机，按"相互连接"把中间件实例归并成部署，报告每种软件的套数、每套的节点数、客户端（范围内主机名与其他地址的数量）以及单点、无客户端、同机多实例等标记。调用方对列表中任一主机无权访问时整次调用被拒，且不指出是哪台；限速按主机数计。
- 没有新增 sudo 命令。
- `handover-review` 增加数据盘、中间件套数、单点三组检查。
- 独立对抗性审核：授权、限速、地址不外泄等均未被攻破；发现并修复了单台主机的超大输出可使服务停顿约 90 秒、连接清单缺失时误报"无客户端"两个问题。
- 限制：只看进程、端口与连接，不登录中间件；复制是否正常、集群是否健康不在本批范围内。

## 0.2.0rc1（2026-12-30，发布候选）

重新设计：从"每台目标机部署固定采集器"改为"工作站侧只读命令目录经 SSH 执行"，目标机不再安装任何组件。设计见 `docs/spec/`。

### M1
- 8 个只读 MCP 工具：`list_hosts`、`get_host_facts`、`get_resource_usage`、`get_disk_usage`、`list_processes`、`list_services`、`get_service_detail`、`list_listeners`。
- stdio MCP 服务 `opslens serve`；接入检查 `opslens check-host`；审计查询 `opslens audit`。
- 命令目录：目标机上可执行的全部命令固定在 `contracts/catalog.md`；M1 唯一的 sudo 规则是 `ss -H -lntup`。
- 配置改为 TOML；按主机设置敏感级别（`standard`、`restricted`、`metadata_only`）。
- 命令行脱敏；SQLite 审计与证据，审计先于执行。
- Skills：`deployment-verification`、`routine-inspection`。
- 目标机接入材料：sudoers 模板与接入手册。
- 契约 `contracts/`（v0.2.2）及标准库实现的契约校验器。

### M2
- 新增 11 个只读工具：`read_config`、`list_directory`、`read_log`、`read_journal`、`get_process_detail`、`list_connections`、`get_network_config`、`get_kernel_params`、`get_io_stats`、`get_scheduled_tasks`、`list_containers`。
- 路径策略：文件与日志工具只能访问配置中逐台放行的目录（`read_paths`、`log_paths`）；密钥类文件一律拒绝；符号链接解析后复核。
- 文本脱敏：配置与日志中的口令（键值、空格分隔、XML、YAML 多行、URL 凭据、认证头、常见令牌形态）。
- sudoers 模板增至四条写死的只读命令，每条可单独删除；`check-host` 逐条检查并检查读日志所需的组。
- 被取消或因断开而中断的调用在审计中记为 `CANCELLED`。
- Skills：新增 `handover-review`、`troubleshooting`；`deployment-verification` 增加依赖关系核对。
- 契约 v0.3.2。

### M3
- 新增 8 个只读工具：`get_accounts`、`get_sudo_rules`、`get_sshd_config`、`get_firewall_status`、`list_privileged_files`、`get_pending_updates`、`get_cluster_evidence`、`summarize_access_log`。
- sudoers 模板改为 `Cmnd_Alias` 形式，共七条写死的只读命令（新增 `lslogins -p -a --export`、`cvtsudoers -f json /etc/sudoers`、`sshd -T`）。
- `opslens evidence show` / `export`：脱离对话核对报告引用的证据，并校验摘要。
- Skills：新增 `security-baseline`；重写 `architecture-review`；`routine-inspection` 增加访问情况与集群取证。
- 未纳入：防火墙规则与 RHEL 系补丁检查（所需 sudo 命令未获批准）。
- 契约 v0.4.1。

### 真机测试后的修正（契约 v0.4.2）
在一台远程 Ubuntu 24.04 主机上实测后修正：
- `get_host_facts` 判断时间同步不再调用 `timedatectl`（它会在目标机上临时拉起 `systemd-timedated`），改为 `stat` 检查 systemd-timesyncd 的状态文件和 `chronyc -n tracking`。
- 拒绝清单增加以 `_key`、`_dsa`、`_ecdsa` 结尾的文件名（如 `/etc/ssh/ssh_host_ed25519_key`，此前只靠文件权限保护）。
- `state_dir` 路径较长时不再表现为所有主机连接失败：连接复用套接字回退到 `$XDG_RUNTIME_DIR`，否则启动即报明确的配置错误。
- sudo 命令被拒后 10 分钟内不重试，减少未安装 sudoers 模板的目标机上的 sudo 失败记录；`check-host` 提示这类主机应设 `sudo = false`。
- `check-host` 的日志组检查：`adm` 组成员同样可读 journal，不再误报。

### M4：HTTPS 服务形态（契约 v0.5.0）
- 新命令 `opslens serve-http`：在运维节点上作为常驻服务运行，MCP 客户端经 HTTPS（Streamable HTTP）凭令牌调用。stdio 模式不变。
- 每个调用方一个静态令牌（`opslens token new`），配置只存摘要；按调用方限定主机范围（点名或按标签）、工具组上限、敏感级别下限、每分钟调用上限。无权访问的主机与不存在的主机返回相同结果。
- 认证先于一切处理；同一来源连续失败后临时封禁；Host/Origin 校验；请求体上限；未在时限内发完请求的连接被关闭；只接受 TLS 1.2 及以上。
- 审计记录调用方与来源地址，认证失败单独记录（`opslens audit --auth`）。审计库表结构升级到版本 2（原地升级，旧版本无法打开升级后的库）。
- `opslens principal list` / `show`：上线前评审每个调用方实际能访问什么。
- systemd 单元与部署手册（`docs/deploy-http.md`）；接入手册增加 `authorized_keys` 的 `from=` 限制。
- HTTP 服务层经独立对抗性审核：未发现认证绕过和并发身份串扰；发现并修复了停止服务时审计收尾丢失、静默连接耗尽连接数、日志注入等问题。

### 只读账户真机测试后的修正（契约 v0.6.0）
- **修复：`get_accounts` 在较新的系统上把几乎所有账户报为口令为空。** util-linux 2.38 起 `lslogins` 不再区分空口令与禁用口令登录（`*`、`!`）。现在按 `lslogins` 版本判断；Debian、Ubuntu 上用 `passwd -S -a` 准确判定；仍无法确定的账户 `password_empty` 为 `null` 并说明原因。
- `password_last_change` 固定为 `YYYY-MM-DD`（此前是无法解析的短格式）；`password_locked` 统一表示"不能用口令登录"；新增 `password_empty_source`。
- **sudoers 模板有变化，已部署的目标机须重装模板**：`lslogins -p -a --export` 改为 `lslogins -p -a --export --time-format=iso`；新增 `passwd -S -a`。共八条命令。

### 移除
- v0.1 的采集器、HTTPS 网关、双中心报告及其测试和示例（保留在 git 历史，提交 `ff29578`）。

### 已知限制
- 仅在 Ubuntu 24.04 上用真实输出验证（含一台远程主机）；sudo 成功路径未在真机验证；`chronyc` 的输出解析只有合成样例；HTTPS 服务的 systemd 单元、反向代理部署和托管平台客户端未实测。详见 README。

## 0.1.0

试点版：10 个只读 MCP 工具、目标机采集器、HTTPS 网关、SQLite 审计、双中心架构报告。
