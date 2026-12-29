# Changelog

## 0.2.0（未发布）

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

### 移除
- v0.1 的采集器、HTTPS 网关、双中心报告及其测试和示例（保留在 git 历史，提交 `ff29578`）。

### 已知限制
- 仅在 Ubuntu 24.04 上用真实输出验证；sudo 成功路径未在真机验证。详见 README。

## 0.1.0

试点版：10 个只读 MCP 工具、目标机采集器、HTTPS 网关、SQLite 审计、双中心架构报告。
